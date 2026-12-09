package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/foxws/terminal-bridge/internal/session"
	"github.com/foxws/terminal-bridge/internal/sshtest"
	"github.com/foxws/terminal-bridge/internal/token"
)

var secret = []byte("a-test-secret-that-is-long-enough-to-sign")

const origin = "https://pods.example.com"

type ended struct {
	claims token.Claims
	result session.Result
}

type harness struct {
	t      *testing.T
	ssh    *sshtest.Server
	bridge *Server
	http   *httptest.Server
	ended  chan ended
	jti    atomic.Int64
}

func newHarness(t *testing.T, configure ...func(*Config)) *harness {
	t.Helper()

	key := sshtest.NewKey(t)

	h := &harness{t: t, ssh: sshtest.Start(t, key.PublicKey()), ended: make(chan ended, 16)}

	cfg := Config{
		Secret:             secret,
		AllowedOrigins:     []string{origin},
		MaxSessions:        20,
		MaxSessionsPerUser: 3,
		SSH:                session.Options{Signer: key, ConnectTimeout: 5 * time.Second},
		FirstResizeWait:    time.Second,
		OnEnd:              func(c token.Claims, r session.Result) { h.ended <- ended{c, r} },
	}

	for _, f := range configure {
		f(&cfg)
	}

	h.bridge = New(cfg)
	h.http = httptest.NewServer(h.bridge)

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		_ = h.bridge.Shutdown(ctx)
		h.http.Close()
	})

	return h
}

// token signs claims for the SSH server, changed by the given functions.
func (h *harness) token(change ...func(*token.Claims)) string {
	now := time.Now()

	c := token.Claims{
		V:           1,
		JTI:         fmt.Sprintf("01KCAMV6P0R3ZJ8W5Q7HXN2T%02d", h.jti.Add(1)),
		Sub:         "1",
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(30 * time.Second).Unix(),
		Target:      h.ssh.Target(h.t),
		IdleTimeout: 900,
		MaxDuration: 28800,
		Callback:    "http://localhost/terminal-sessions/x/closed",
	}

	for _, f := range change {
		f(&c)
	}

	b, err := json.Marshal(c)
	if err != nil {
		h.t.Fatal(err)
	}

	payload := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))

	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func (h *harness) dial(tok, from string) (*websocket.Conn, *http.Response, error) {
	header := http.Header{}
	if from != "" {
		header.Set("Origin", from)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return websocket.Dial(ctx, h.http.URL+"/terminal?token="+tok, &websocket.DialOptions{HTTPHeader: header})
}

func (h *harness) connect(tok string) *websocket.Conn {
	h.t.Helper()

	conn, _, err := h.dial(tok, origin)
	if err != nil {
		h.t.Fatal(err)
	}

	h.t.Cleanup(func() { _ = conn.CloseNow() })

	return conn
}

func (h *harness) end() ended {
	h.t.Helper()

	select {
	case e := <-h.ended:
		return e
	case <-time.After(10 * time.Second):
		h.t.Fatal("no session ended")

		return ended{}
	}
}

func send(t *testing.T, conn *websocket.Conn, typ websocket.MessageType, s string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := conn.Write(ctx, typ, []byte(s)); err != nil {
		t.Fatal(err)
	}
}

func resize(t *testing.T, conn *websocket.Conn, cols, rows int) {
	t.Helper()

	send(t, conn, websocket.MessageText, fmt.Sprintf(`{"type":"resize","cols":%d,"rows":%d}`, cols, rows))
}

// received is what the browser got: the output, the exit message as it was
// sent, and the close status.
type received struct {
	output string
	exit   string
	status websocket.StatusCode
}

// readUntil reads until the output contains want, or until the connection
// closes when want is empty.
func readUntil(t *testing.T, conn *websocket.Conn, want string) received {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var r received

	for {
		typ, b, err := conn.Read(ctx)
		if err != nil {
			r.status = websocket.CloseStatus(err)
			if want != "" {
				t.Fatalf("closed (%v) before %q, output %q", err, want, r.output)
			}

			return r
		}

		switch typ {
		case websocket.MessageBinary:
			if r.exit != "" {
				t.Fatalf("output after the exit message: %q", b)
			}

			r.output += string(b)
		case websocket.MessageText:
			if r.exit != "" {
				t.Fatalf("a second text message: %s", b)
			}

			r.exit = string(b)
		}

		if want != "" && strings.Contains(r.output, want) {
			return r
		}
	}
}

func waitForPty(t *testing.T, s *sshtest.Server) sshtest.PtyRequest {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		if p := s.PtyRequests(); len(p) > 0 {
			return p[0]
		}

		if time.Now().After(deadline) {
			t.Fatal("no pty-req")
		}

		time.Sleep(10 * time.Millisecond)
	}
}

func TestHealthz(t *testing.T) {
	h := newHarness(t)

	resp, err := http.Get(h.http.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestSession(t *testing.T) {
	h := newHarness(t)
	tok := h.token()
	conn := h.connect(tok)

	resize(t, conn, 120, 40)

	if p := waitForPty(t, h.ssh); p != (sshtest.PtyRequest{Term: "xterm-256color", Size: sshtest.Size{Cols: 120, Rows: 40}}) {
		t.Fatalf("pty-req %+v", p)
	}

	send(t, conn, websocket.MessageBinary, "hello\n")
	readUntil(t, conn, "hello\r\n")

	resize(t, conn, 100, 30)

	select {
	case got := <-h.ssh.Resizes:
		if got != (sshtest.Size{Cols: 100, Rows: 30}) {
			t.Fatalf("resized to %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no window-change")
	}

	send(t, conn, websocket.MessageBinary, "exit 3\n")

	r := readUntil(t, conn, "")
	if r.exit != `{"type":"exit","reason":"exited","exit_code":3}` {
		t.Fatalf("exit message %s", r.exit)
	}

	if !strings.HasSuffix(r.output, "bye\r\n") || r.status != websocket.StatusNormalClosure {
		t.Fatalf("output %q, status %v", r.output, r.status)
	}

	e := h.end()
	if e.result.Reason != session.Exited || *e.result.ExitCode != 3 || e.claims.JTI != "01KCAMV6P0R3ZJ8W5Q7HXN2T01" {
		t.Fatalf("ended %+v", e)
	}

	if n := h.bridge.Sessions(); n != 0 {
		t.Fatalf("%d sessions still open", n)
	}
}

func TestCommand(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token(func(c *token.Claims) {
		c.Target = h.ssh.Target(t, "printf", "%s", "it's done")
	}))

	resize(t, conn, 80, 24)

	r := readUntil(t, conn, "")
	if r.output != "it's done" || r.exit != `{"type":"exit","reason":"exited","exit_code":0}` {
		t.Fatalf("got %+v", r)
	}
}

func TestDefaultSizeWhenKeystrokesComeFirst(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token())

	send(t, conn, websocket.MessageBinary, "first\n")
	readUntil(t, conn, "first\r\n")

	if p := waitForPty(t, h.ssh); p.Size != (sshtest.Size{Cols: 80, Rows: 24}) {
		t.Fatalf("pty-req %+v", p)
	}
}

func TestDefaultSizeAfterWaiting(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.FirstResizeWait = 50 * time.Millisecond })
	h.connect(h.token())

	if p := waitForPty(t, h.ssh); p.Size != (sshtest.Size{Cols: 80, Rows: 24}) {
		t.Fatalf("pty-req %+v", p)
	}
}

func TestIgnoresUnknownControlMessages(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token())

	send(t, conn, websocket.MessageText, `{"type":"ping"}`)
	send(t, conn, websocket.MessageText, `not json`)
	resize(t, conn, 90, 20)

	if p := waitForPty(t, h.ssh); p.Size != (sshtest.Size{Cols: 90, Rows: 20}) {
		t.Fatalf("pty-req %+v", p)
	}
}

func TestRefuses(t *testing.T) {
	h := newHarness(t)

	reused := h.token()
	h.connect(reused)

	bad := h.token()
	bad = bad[:len(bad)-1] + map[bool]string{true: "0", false: "1"}[bad[len(bad)-1] != '0']

	tests := []struct {
		name   string
		token  string
		origin string
		status int
		body   string
	}{
		{"a bad MAC", bad, origin, http.StatusUnauthorized, "bad signature"},
		{"no token", "", origin, http.StatusUnauthorized, "malformed"},
		{"an expired token", h.token(func(c *token.Claims) { c.ExpiresAt = time.Now().Add(-time.Minute).Unix() }), origin, http.StatusUnauthorized, "expired"},
		{"a reused token", reused, origin, http.StatusUnauthorized, "already used"},
		{"another origin", h.token(), "https://evil.example.com", http.StatusForbidden, "origin"},
		{"an origin with another scheme", h.token(), "http://pods.example.com", http.StatusForbidden, "origin"},
		{"no origin", h.token(), "", http.StatusForbidden, "origin"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, resp, err := h.dial(tt.token, tt.origin)
			if err == nil {
				t.Fatal("upgraded")
			}

			if resp == nil || resp.StatusCode != tt.status {
				t.Fatalf("response %+v, want %d", resp, tt.status)
			}

			body, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(body), tt.body) {
				t.Fatalf("body %q, want %q", body, tt.body)
			}
		})
	}
}

func TestLimitsSessions(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.MaxSessions = 3
		c.MaxSessionsPerUser = 2
	})

	h.connect(h.token())
	h.connect(h.token())

	// A third for the same user is refused.
	third := h.token()
	if _, resp, err := h.dial(third, origin); err == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third for user 1: %v", err)
	}

	h.connect(h.token(func(c *token.Claims) { c.Sub = "2" }))

	// Three in all.
	if _, resp, err := h.dial(h.token(func(c *token.Claims) { c.Sub = "3" }), origin); err == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("fourth in all: %v", err)
	}

	if n := h.bridge.Sessions(); n != 3 {
		t.Fatalf("%d sessions", n)
	}
}

func TestEndedSessionFreesItsPlace(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxSessionsPerUser = 1 })

	conn := h.connect(h.token())
	send(t, conn, websocket.MessageBinary, "exit 0\n")
	readUntil(t, conn, "")
	h.end()

	h.connect(h.token())
}

func TestWrongHostKey(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token(func(c *token.Claims) {
		c.Target.HostKey = sshtest.AuthorizedKey(sshtest.NewKey(t).PublicKey())
	}))

	resize(t, conn, 80, 24)

	if r := readUntil(t, conn, ""); r.exit != `{"type":"exit","reason":"error","exit_code":null}` {
		t.Fatalf("exit message %s", r.exit)
	}

	if e := h.end(); e.result.Reason != session.Error || !errors.Is(e.result.Err, session.ErrHostKey) {
		t.Fatalf("ended %+v", e.result)
	}
}

func TestIdleTimeout(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token(func(c *token.Claims) { c.IdleTimeout = 1 }))

	resize(t, conn, 80, 24)

	if r := readUntil(t, conn, ""); r.exit != `{"type":"exit","reason":"idle_timeout","exit_code":null}` {
		t.Fatalf("exit message %s", r.exit)
	}

	if e := h.end(); e.result.Reason != session.IdleTimeout {
		t.Fatalf("ended %+v", e.result)
	}
}

func TestBrowserDisconnects(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token())

	send(t, conn, websocket.MessageBinary, "hello\n")
	readUntil(t, conn, "hello")

	_ = conn.CloseNow()

	if e := h.end(); e.result.Reason != session.Disconnected {
		t.Fatalf("ended %+v", e.result)
	}
}

func TestMessageTooBig(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token())

	resize(t, conn, 80, 24)
	waitForPty(t, h.ssh)

	send(t, conn, websocket.MessageBinary, strings.Repeat("x", ReadLimit+1))

	if e := h.end(); e.result.Reason != session.Disconnected {
		t.Fatalf("ended %+v", e.result)
	}
}

func TestShutdown(t *testing.T) {
	h := newHarness(t)
	conn := h.connect(h.token())

	send(t, conn, websocket.MessageBinary, "hello\n")
	readUntil(t, conn, "hello")

	shut := make(chan error, 1)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		shut <- h.bridge.Shutdown(ctx)
	}()

	if r := readUntil(t, conn, ""); r.exit != `{"type":"exit","reason":"error","exit_code":null}` || r.status != websocket.StatusNormalClosure {
		t.Fatalf("got %+v", r)
	}

	if e := h.end(); e.result.Reason != session.Error || !errors.Is(e.result.Err, ErrShutdown) {
		t.Fatalf("ended %+v", e.result)
	}

	if err := <-shut; err != nil {
		t.Fatal(err)
	}

	if _, resp, err := h.dial(h.token(), origin); err == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("after shutdown: %v", err)
	}
}
