// Package server serves the bridge over HTTP: /healthz, and the WebSocket a
// browser opens with a ticket's token, which it streams to an SSH session.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/foxws/terminal-bridge/internal/session"
	"github.com/foxws/terminal-bridge/internal/token"
)

// ReadLimit bounds a message from the browser: a paste, or a control message.
const ReadLimit = 64 << 10

// writeTimeout bounds sending one message to the browser. A browser that
// doesn't read for that long is treated as gone.
const writeTimeout = 30 * time.Second

// ErrShutdown is the cause sessions are closed with by Shutdown.
var ErrShutdown = errors.New("server: shutting down")

// Config is the server's configuration, fixed once it starts.
type Config struct {
	// Secret is the secret shared with Laravel, at least 32 bytes.
	Secret []byte
	// AllowedOrigins are the exact origins a browser may connect from, such as
	// https://pods.example.com.
	AllowedOrigins []string
	// MaxSessions and MaxSessionsPerUser bound the sessions open at once, in
	// all and per sub.
	MaxSessions        int
	MaxSessionsPerUser int
	// SSH is the bridge's key and the connect timeout.
	SSH session.Options
	// FirstResizeWait is how long to wait for the browser's size before
	// opening the PTY at the default size. Zero means one second.
	FirstResizeWait time.Duration
	// OnEnd is called once each session has ended and its WebSocket is
	// closed, to send the callback. It may be nil.
	OnEnd func(token.Claims, session.Result)
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
}

// Server is the bridge's HTTP handler.
type Server struct {
	cfg  Config
	seen *token.Seen
	mux  *http.ServeMux

	// ctx is cancelled by Shutdown, and every session's context derives from it.
	ctx    context.Context
	cancel context.CancelCauseFunc

	mu       sync.Mutex
	closing  bool
	total    int
	perUser  map[string]int
	sessions sync.WaitGroup
}

// New returns a server for the configuration.
func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.FirstResizeWait == 0 {
		cfg.FirstResizeWait = time.Second
	}

	ctx, cancel := context.WithCancelCause(context.Background())

	s := &Server{
		cfg:     cfg,
		seen:    token.NewSeen(),
		mux:     http.NewServeMux(),
		ctx:     ctx,
		cancel:  cancel,
		perUser: make(map[string]int),
	}

	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})

	// Any other path: Caddy may forward /terminal as it is or without it.
	s.mux.HandleFunc("GET /", s.terminal)

	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Shutdown refuses new sessions, closes the open ones with Error, and waits
// for them to end, their OnEnd included, or for ctx.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()

	s.cancel(ErrShutdown)

	done := make(chan struct{})
	go func() {
		s.sessions.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Sessions is the number of sessions open.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.total
}

func (s *Server) terminal(w http.ResponseWriter, r *http.Request) {
	log := s.cfg.Logger

	origin := r.Header.Get("Origin")
	if origin == "" || !slices.Contains(s.cfg.AllowedOrigins, origin) {
		log.Warn("refused", "status", http.StatusForbidden, "reason", "origin")
		http.Error(w, "origin not allowed", http.StatusForbidden)

		return
	}

	now := s.cfg.Now()

	claims, err := token.Verify(r.URL.Query().Get("token"), s.cfg.Secret, now)
	if err != nil {
		log.Warn("refused", "status", http.StatusUnauthorized, "reason", err.Error())
		http.Error(w, err.Error(), http.StatusUnauthorized)

		return
	}

	log = log.With("jti", claims.JTI, "sub", claims.Sub, "host", claims.Target.Host)

	if status, reason := s.reserve(claims.Sub); status != 0 {
		log.Warn("refused", "status", status, "reason", reason)
		http.Error(w, reason, status)

		return
	}

	defer s.release(claims.Sub)

	if err := s.seen.Accept(claims, now); err != nil {
		log.Warn("refused", "status", http.StatusUnauthorized, "reason", err.Error())
		http.Error(w, err.Error(), http.StatusUnauthorized)

		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Checked exactly above already: this is a second check.
		OriginPatterns: s.cfg.AllowedOrigins,
	})
	if err != nil {
		log.Warn("refused", "reason", "upgrade", "error", err.Error())

		return
	}

	conn.SetReadLimit(ReadLimit)

	start := time.Now()
	result := s.stream(conn, claims)

	attrs := []any{"reason", result.Reason, "duration", time.Since(start).Round(time.Millisecond).String()}
	if result.ExitCode != nil {
		attrs = append(attrs, "exit_code", *result.ExitCode)
	}

	if result.Err != nil {
		attrs = append(attrs, "error", result.Err.Error())
	}

	log.Info("session ended", attrs...)

	if s.cfg.OnEnd != nil {
		s.cfg.OnEnd(claims, result)
	}
}

// reserve counts a session for sub, or says why it can't be opened.
func (s *Server) reserve(sub string) (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.closing:
		return http.StatusServiceUnavailable, "shutting down"
	case s.total >= s.cfg.MaxSessions:
		return http.StatusTooManyRequests, "too many sessions"
	case s.perUser[sub] >= s.cfg.MaxSessionsPerUser:
		return http.StatusTooManyRequests, "too many sessions for this user"
	}

	s.total++
	s.perUser[sub]++
	s.sessions.Add(1)

	return 0, ""
}

func (s *Server) release(sub string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.total--

	if s.perUser[sub]--; s.perUser[sub] <= 0 {
		delete(s.perUser, sub)
	}

	s.sessions.Done()
}

// message is what the browser sent: keystrokes, or a resize.
type message struct {
	data   []byte
	resize *session.Size
}

// control is a text frame from the browser.
type control struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

// exit is the text frame sent just before the WebSocket closes. exit_code is
// null when the session has none.
type exit struct {
	Type     string `json:"type"`
	Reason   string `json:"reason"`
	ExitCode *int   `json:"exit_code"`
}

// stream connects the WebSocket to an SSH session until it ends, then sends
// the exit message and closes the WebSocket.
func (s *Server) stream(conn *websocket.Conn, claims token.Claims) session.Result {
	defer func() { _ = conn.CloseNow() }()

	ctx, cancel := context.WithCancelCause(s.ctx)
	defer cancel(nil)

	messages := make(chan message, 16)
	readDone := make(chan struct{})

	go func() {
		defer close(readDone)
		defer close(messages)

		read(ctx, conn, messages)

		// The browser went away, or the connection was closed after the end.
		cancel(session.ErrDisconnected)
	}()

	size, pending := s.firstSize(ctx, messages)

	result := s.run(ctx, conn, claims, size, pending, messages)

	if result.Reason != session.Disconnected {
		b, _ := json.Marshal(exit{Type: "exit", Reason: string(result.Reason), ExitCode: result.ExitCode})

		wctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		_ = conn.Write(wctx, websocket.MessageText, b)
		cancel()

		_ = conn.Close(websocket.StatusNormalClosure, string(result.Reason))
	}

	_ = conn.CloseNow()
	<-readDone

	return result
}

// firstSize waits briefly for the browser's size, which the PTY is opened
// with. A data message before it is kept for the session.
func (s *Server) firstSize(ctx context.Context, messages <-chan message) (session.Size, []message) {
	timer := time.NewTimer(s.cfg.FirstResizeWait)
	defer timer.Stop()

	select {
	case m, ok := <-messages:
		switch {
		case !ok:
			return session.DefaultSize, nil
		case m.resize != nil:
			return *m.resize, nil
		default:
			// Keystrokes first: the browser isn't sending a size.
			return session.DefaultSize, []message{m}
		}

	case <-timer.C:
	case <-ctx.Done():
	}

	return session.DefaultSize, nil
}

func (s *Server) run(ctx context.Context, conn *websocket.Conn, claims token.Claims, size session.Size, pending []message, messages <-chan message) session.Result {
	sess, err := session.Dial(ctx, s.cfg.SSH, claims.Target, size)
	if err != nil {
		if errors.Is(context.Cause(ctx), session.ErrDisconnected) {
			return session.Result{Reason: session.Disconnected}
		}

		return session.Result{Reason: session.Error, Err: err}
	}

	go func() {
		for _, m := range pending {
			apply(sess, m)
		}

		for m := range messages {
			apply(sess, m)
		}
	}()

	// Not ctx: a write cancelled by its context closes the WebSocket, and the
	// exit message is still to be sent.
	out := writerFunc(func(p []byte) (int, error) {
		wctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		defer cancel()

		if err := conn.Write(wctx, websocket.MessageBinary, p); err != nil {
			return 0, err
		}

		return len(p), nil
	})

	return sess.Run(ctx, out, claims.Idle(), claims.Max())
}

func apply(sess *session.Session, m message) {
	if m.resize != nil {
		_ = sess.Resize(*m.resize)

		return
	}

	_, _ = sess.Write(m.data)
}

// read passes the browser's messages on until the connection fails or is
// closed. It doesn't read with ctx: a read cancelled by its context closes
// the WebSocket before the exit message is sent.
func read(ctx context.Context, conn *websocket.Conn, messages chan<- message) {
	for {
		typ, b, err := conn.Read(context.Background())
		if err != nil {
			return
		}

		var m message

		switch typ {
		case websocket.MessageBinary:
			m.data = b

		case websocket.MessageText:
			var c control
			if json.Unmarshal(b, &c) != nil || c.Type != "resize" {
				// Unknown control messages are ignored.
				continue
			}

			m.resize = &session.Size{Cols: c.Cols, Rows: c.Rows}

		default:
			continue
		}

		select {
		case messages <- m:
		case <-ctx.Done():
			return
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
