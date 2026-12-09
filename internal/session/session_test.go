package session

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/foxws/terminal-bridge/internal/sshtest"
)

type fixture struct {
	t      *testing.T
	server *sshtest.Server
	opts   Options
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	client := sshtest.NewKey(t)

	return &fixture{
		t:      t,
		server: sshtest.Start(t, client.PublicKey()),
		opts:   Options{Signer: client, ConnectTimeout: 5 * time.Second},
	}
}

func (f *fixture) dial(size Size, command ...string) *Session {
	f.t.Helper()

	s, err := Dial(context.Background(), f.opts, f.server.Target(f.t, command...), size)
	if err != nil {
		f.t.Fatal(err)
	}

	f.t.Cleanup(func() { _ = s.Close() })

	return s
}

// run starts Run and returns its result on a channel.
func run(ctx context.Context, s *Session, out io.Writer, idle, maxDuration time.Duration) <-chan Result {
	done := make(chan Result, 1)
	go func() { done <- s.Run(ctx, out, idle, maxDuration) }()

	return done
}

func wait(t *testing.T, done <-chan Result) Result {
	t.Helper()

	select {
	case r := <-done:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("Run didn't return")

		return Result{}
	}
}

func expect(t *testing.T, r Result, reason Reason, code *int) {
	t.Helper()

	if r.Reason != reason {
		t.Fatalf("reason %q (err %v), want %q", r.Reason, r.Err, reason)
	}

	switch {
	case code == nil && r.ExitCode != nil:
		t.Fatalf("exit code %d, want none", *r.ExitCode)
	case code != nil && r.ExitCode == nil:
		t.Fatalf("no exit code, want %d", *code)
	case code != nil && *r.ExitCode != *code:
		t.Fatalf("exit code %d, want %d", *r.ExitCode, *code)
	}
}

func ptr(n int) *int { return &n }

func TestShell(t *testing.T) {
	f := newFixture(t)
	s := f.dial(Size{Cols: 100, Rows: 30})

	if got := f.server.PtyRequests(); len(got) != 1 || got[0] != (sshtest.PtyRequest{Term: "xterm-256color", Size: sshtest.Size{Cols: 100, Rows: 30}}) {
		t.Fatalf("pty requests: %+v", got)
	}

	out := &sshtest.Output{}
	done := run(context.Background(), s, out, time.Minute, time.Minute)

	if _, err := s.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}

	out.WaitFor(t, "hello\r\n")

	if err := s.Resize(Size{Cols: 120, Rows: 40}); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-f.server.Resizes:
		if got != (sshtest.Size{Cols: 120, Rows: 40}) {
			t.Fatalf("resized to %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no window-change")
	}

	if _, err := s.Write([]byte("exit 3\n")); err != nil {
		t.Fatal(err)
	}

	expect(t, wait(t, done), Exited, ptr(3))

	// The output written just before the exit reaches the browser.
	if !strings.HasSuffix(out.String(), "bye\r\n") {
		t.Fatalf("output %q", out.String())
	}
}

func TestDefaultSize(t *testing.T) {
	f := newFixture(t)
	f.dial(Size{})

	if got := f.server.PtyRequests(); len(got) != 1 || got[0].Size != (sshtest.Size{Cols: DefaultSize.Cols, Rows: DefaultSize.Rows}) {
		t.Fatalf("pty requests: %+v", got)
	}
}

func TestRefusesSizeOutOfRange(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	for _, size := range []Size{{0, 24}, {80, 0}, {-1, 24}, {MaxSize + 1, 24}, {80, MaxSize + 1}} {
		if err := s.Resize(size); err == nil {
			t.Fatalf("resized to %+v", size)
		}
	}
}

func TestCommand(t *testing.T) {
	// What laravel-terminal's test sends, quoted as PHP's escapeshellarg does.
	got := Command([]string{"podman", "exec", "-it", "systemd-web", "sh"})
	want := `sh -c 'eval "$(printf %s "$1" | base64 -d)"' pods ` +
		base64.StdEncoding.EncodeToString([]byte(`'podman' 'exec' '-it' 'systemd-web' 'sh'`))

	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestRunsCommand(t *testing.T) {
	tests := []struct {
		name    string
		command []string
		output  string
		code    int
	}{
		{"quoted arguments", []string{"printf", "%s|%s|%s", "it's", "a b", "$HOME `x` \\ \"q\""}, "it's|a b|$HOME `x` \\ \"q\"", 0},
		{"an exit code", []string{"sh", "-c", "printf done; exit 7"}, "done", 7},
		{"a missing command", []string{"/nonexistent/command"}, "", 127},
	}

	// sshd runs the command with the user's login shell, which may be any of
	// these. CI installs them all, so a missing one fails there.
	for _, shell := range []string{"sh", "bash", "fish", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				if os.Getenv("CI") != "" {
					t.Fatalf("%s isn't installed", shell)
				}

				t.Skipf("%s isn't installed", shell)
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					f := newFixture(t)
					f.server.Shell = shell
					s := f.dial(DefaultSize, tt.command...)

					out := &sshtest.Output{}
					r := wait(t, run(context.Background(), s, out, time.Minute, time.Minute))

					expect(t, r, Exited, ptr(tt.code))

					if tt.output != "" && out.String() != tt.output {
						t.Fatalf("output %q, want %q", out.String(), tt.output)
					}
				})
			}
		})
	}
}

func TestRefusesWrongHostKey(t *testing.T) {
	f := newFixture(t)
	target := f.server.Target(t)
	target.HostKey = sshtest.AuthorizedKey(sshtest.NewKey(t).PublicKey())

	if _, err := Dial(context.Background(), f.opts, target, DefaultSize); !errors.Is(err, ErrHostKey) {
		t.Fatalf("got %v, want ErrHostKey", err)
	}
}

func TestRefusesUnparsableHostKey(t *testing.T) {
	f := newFixture(t)
	target := f.server.Target(t)
	target.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample"

	if _, err := Dial(context.Background(), f.opts, target, DefaultSize); !errors.Is(err, ErrHostKey) {
		t.Fatalf("got %v, want ErrHostKey", err)
	}
}

func TestRefusedByServer(t *testing.T) {
	f := newFixture(t)
	f.opts.Signer = sshtest.NewKey(t)

	if _, err := Dial(context.Background(), f.opts, f.server.Target(t), DefaultSize); err == nil {
		t.Fatal("signed in with an unknown key")
	}
}

func TestConnectTimeout(t *testing.T) {
	// A server that accepts the connection but never answers the handshake.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}

			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	f := newFixture(t)
	f.opts.ConnectTimeout = 200 * time.Millisecond
	target := f.server.Target(t)
	target.Port = l.Addr().(*net.TCPAddr).Port

	start := time.Now()

	if _, err := Dial(context.Background(), f.opts, target, DefaultSize); err == nil {
		t.Fatal("connected")
	}

	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestIdleTimeout(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	start := time.Now()
	r := wait(t, run(context.Background(), s, &sshtest.Output{}, 200*time.Millisecond, time.Minute))

	expect(t, r, IdleTimeout, nil)

	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("timed out after %v", d)
	}
}

func TestActivityKeepsSessionOpen(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	const idle = 300 * time.Millisecond

	start := time.Now()
	done := run(context.Background(), s, &sshtest.Output{}, idle, time.Minute)

	for range 6 {
		time.Sleep(100 * time.Millisecond)

		if _, err := s.Write([]byte("x\n")); err != nil {
			t.Fatal(err)
		}
	}

	expect(t, wait(t, done), IdleTimeout, nil)

	if d := time.Since(start); d < 600*time.Millisecond+idle {
		t.Fatalf("timed out after %v, while in use", d)
	}
}

func TestMaxDuration(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	expect(t, wait(t, run(context.Background(), s, &sshtest.Output{}, time.Minute, 200*time.Millisecond)), MaxDuration, nil)
}

func TestDisconnected(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	ctx, cancel := context.WithCancelCause(context.Background())
	done := run(ctx, s, &sshtest.Output{}, time.Minute, time.Minute)

	cancel(ErrDisconnected)

	expect(t, wait(t, done), Disconnected, nil)
}

func TestCancelledOtherwise(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	shutdown := errors.New("shutting down")

	ctx, cancel := context.WithCancelCause(context.Background())
	done := run(ctx, s, &sshtest.Output{}, time.Minute, time.Minute)

	cancel(shutdown)

	r := wait(t, done)
	expect(t, r, Error, nil)

	if !errors.Is(r.Err, shutdown) {
		t.Fatalf("err %v", r.Err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("browser gone") }

func TestOutputFails(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	done := run(context.Background(), s, failingWriter{}, time.Minute, time.Minute)

	if _, err := s.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}

	expect(t, wait(t, done), Disconnected, nil)
}

func TestClosesConnection(t *testing.T) {
	f := newFixture(t)
	s := f.dial(DefaultSize)

	expect(t, wait(t, run(context.Background(), s, &sshtest.Output{}, time.Minute, 50*time.Millisecond)), MaxDuration, nil)

	if _, err := s.Write([]byte("x\n")); err == nil {
		t.Fatal("wrote to a closed session")
	}
}
