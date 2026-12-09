// Package session opens an SSH session with a PTY on a ticket's target and
// streams it, until the remote side exits, the browser goes away or a timeout
// closes it.
package session

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/foxws/terminal-bridge/internal/token"
)

// Reason is why a session ended, as the callback reports it.
type Reason string

const (
	Exited       Reason = "exited"
	Disconnected Reason = "disconnected"
	IdleTimeout  Reason = "idle_timeout"
	MaxDuration  Reason = "max_duration"
	Error        Reason = "error"
)

// Term is the terminal type the PTY is requested with.
const Term = "xterm-256color"

// MaxSize bounds the columns and rows a browser may ask for.
const MaxSize = 1000

// drainTimeout bounds how long Run waits for the last output once the remote
// side has exited.
const drainTimeout = 2 * time.Second

var (
	// ErrDisconnected is the cause to cancel Run's context with when the
	// browser goes away. Any other cause ends the session with Error.
	ErrDisconnected = errors.New("session: browser disconnected")

	// ErrHostKey is returned by Dial when the host's key isn't the one in the
	// token, or the token's key can't be parsed.
	ErrHostKey = errors.New("session: host key mismatch")

	errSize = errors.New("session: size out of range")
)

// Size is a terminal's size in characters.
type Size struct {
	Cols int
	Rows int
}

// DefaultSize is used until the browser sends one.
var DefaultSize = Size{Cols: 80, Rows: 24}

func (s Size) valid() bool {
	return s.Cols >= 1 && s.Cols <= MaxSize && s.Rows >= 1 && s.Rows <= MaxSize
}

// Options are the bridge's side of a connection, the same for every session.
type Options struct {
	// Signer is the bridge's private key.
	Signer ssh.Signer
	// ConnectTimeout bounds the TCP connection and the SSH handshake.
	ConnectTimeout time.Duration
}

// Result is how a session ended. ExitCode is nil when the remote side didn't
// report one. Err says what went wrong for Error, for the log.
type Result struct {
	Reason   Reason
	ExitCode *int
	Err      error
}

// Session is an SSH session with a PTY, started and ready for Run.
type Session struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader

	// last is when input or output last went through, in Unix nanoseconds.
	last      atomic.Int64
	closeOnce sync.Once
}

// Dial connects to the target as its user with the bridge's key, accepting
// only the host key from the token, requests a PTY of the given size and
// starts the login shell, or the target's command when there is one.
func Dial(ctx context.Context, opts Options, target token.Target, size Size) (*Session, error) {
	if !size.valid() {
		size = DefaultSize
	}

	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.HostKey))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHostKey, err)
	}

	fixed := ssh.FixedHostKey(hostKey)

	config := &ssh.ClientConfig{
		User: target.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(opts.Signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := fixed(hostname, remote, key); err != nil {
				return ErrHostKey
			}

			return nil
		},
		HostKeyAlgorithms: hostKeyAlgorithms(hostKey),
		Timeout:           opts.ConnectTimeout,
	}

	client, err := dial(ctx, net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), config)
	if err != nil {
		return nil, err
	}

	s, err := start(client, target.Command, size)
	if err != nil {
		_ = client.Close()

		return nil, err
	}

	s.touch()

	return s, nil
}

func dial(ctx context.Context, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	if config.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, config.Timeout)
		defer cancel()
	}

	var d net.Dialer

	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("session: connect: %w", err)
	}

	// The handshake has no context of its own: closing the connection ends it.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if !stop() {
		if err == nil {
			_ = c.Close()
		}

		return nil, fmt.Errorf("session: handshake: %w", ctx.Err())
	}

	if err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("session: handshake: %w", err)
	}

	return ssh.NewClient(c, chans, reqs), nil
}

func start(client *ssh.Client, command []string, size Size) (*Session, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("session: open: %w", err)
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("session: stdin: %w", err)
	}

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("session: stdout: %w", err)
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	if err := sess.RequestPty(Term, size.Rows, size.Cols, modes); err != nil {
		return nil, fmt.Errorf("session: pty: %w", err)
	}

	if len(command) == 0 {
		err = sess.Shell()
	} else {
		err = sess.Start(Command(command))
	}

	if err != nil {
		return nil, fmt.Errorf("session: start: %w", err)
	}

	return &Session{client: client, sess: sess, stdin: stdin, stdout: stdout}, nil
}

// hostKeyAlgorithms makes the server present the pinned key, when it has
// keys of other types too.
func hostKeyAlgorithms(key ssh.PublicKey) []string {
	if key.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}

	return []string{key.Type()}
}

// Command is what the bridge asks sshd to run for a command. sshd hands it to
// the user's login shell, which may be fish or zsh, so the command itself is
// quoted for POSIX sh and passed base64'd to a wrapper every common shell
// parses the same way, as Pods' SshHostRunner does.
func Command(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(quoted, " ")))

	return `sh -c 'eval "$(printf %s "$1" | base64 -d)"' pods ` + encoded
}

// Write sends the browser's keystrokes to the session.
func (s *Session) Write(p []byte) (int, error) {
	s.touch()

	return s.stdin.Write(p)
}

// Resize changes the PTY's size. A size out of range is refused.
func (s *Session) Resize(size Size) error {
	if !size.valid() {
		return errSize
	}

	return s.sess.WindowChange(size.Rows, size.Cols)
}

// Close ends the session and its connection. Run calls it before returning.
func (s *Session) Close() error {
	var err error

	s.closeOnce.Do(func() {
		_ = s.sess.Close()
		err = s.client.Close()
	})

	return err
}

func (s *Session) touch() { s.last.Store(time.Now().UnixNano()) }

func (s *Session) idleFor() time.Duration {
	return time.Since(time.Unix(0, s.last.Load()))
}

// Run copies the session's output to out until the session ends, and closes
// it. It ends after idle without input or output, after maxDuration in any
// case, and when ctx is done: with Disconnected when its cause is
// ErrDisconnected, and with Error otherwise. Once it returns, it no longer
// writes to out (unless a write is stuck for longer than a drain timeout), so
// the caller's last message comes last.
func (s *Session) Run(ctx context.Context, out io.Writer, idle, maxDuration time.Duration) Result {
	copyDone := make(chan struct{})

	defer func() {
		_ = s.Close()

		select {
		case <-copyDone:
		case <-time.After(drainTimeout):
		}
	}()

	copied := make(chan error, 1)
	go func() {
		defer close(copyDone)
		copied <- s.copyOut(out)
	}()

	waited := make(chan error, 1)
	go func() { waited <- s.sess.Wait() }()

	idleTimer := time.NewTimer(idle)
	defer idleTimer.Stop()

	maxTimer := time.NewTimer(maxDuration)
	defer maxTimer.Stop()

	for {
		select {
		case err := <-waited:
			// Wait doesn't wait for the output: let the rest reach the browser.
			if copied != nil {
				select {
				case err := <-copied:
					// The browser may have gone meanwhile: the session still exited.
					_ = err
				case <-ctx.Done():
				case <-time.After(drainTimeout):
				}
			}

			return exitResult(err)

		case err := <-copied:
			if err != nil {
				return Result{Reason: Disconnected, Err: err}
			}

			// The output ended: the exit status follows.
			copied = nil

		case <-idleTimer.C:
			if d := s.idleFor(); d < idle {
				idleTimer.Reset(idle - d)

				continue
			}

			return Result{Reason: IdleTimeout}

		case <-maxTimer.C:
			return Result{Reason: MaxDuration}

		case <-ctx.Done():
			cause := context.Cause(ctx)
			if errors.Is(cause, ErrDisconnected) {
				return Result{Reason: Disconnected}
			}

			return Result{Reason: Error, Err: cause}
		}
	}
}

// copyOut copies the output to out. It returns an error only when out fails:
// an error reading from the session is for Wait to report.
func (s *Session) copyOut(out io.Writer) error {
	buf := make([]byte, 32<<10)

	for {
		n, err := s.stdout.Read(buf)
		if n > 0 {
			s.touch()

			if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
		}

		if err != nil {
			return nil
		}
	}
}

func exitResult(err error) Result {
	if err == nil {
		code := 0

		return Result{Reason: Exited, ExitCode: &code}
	}

	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		if exit.Signal() != "" {
			return Result{Reason: Exited}
		}

		code := exit.ExitStatus()

		return Result{Reason: Exited, ExitCode: &code}
	}

	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		return Result{Reason: Exited}
	}

	return Result{Reason: Error, Err: err}
}
