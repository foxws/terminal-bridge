// Package sshtest runs an SSH server in a test's process, for the session and
// server tests. Its shell echoes each line back and exits with N on "exit N".
// A command runs with the server's Shell and -c, as sshd runs it with the
// user's login shell.
package sshtest

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/foxws/terminal-bridge/internal/token"
)

// Size is a terminal's size, as the client asked for it.
type Size struct {
	Cols int
	Rows int
}

// PtyRequest is a pty-req the server received.
type PtyRequest struct {
	Term string
	Size Size
}

// Server is an SSH server in the test's process.
type Server struct {
	Addr    string
	HostKey ssh.PublicKey
	// Shell runs commands, "sh" unless the test sets another.
	Shell string
	// Resizes receives each window-change.
	Resizes chan Size

	mu   sync.Mutex
	ptys []PtyRequest
}

// NewKey generates an ed25519 key.
func NewKey(t testing.TB) ssh.Signer {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	return signer
}

// AuthorizedKey is the key in authorized_keys format, as a token carries it.
func AuthorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// Start starts a Server that accepts the client key, until the test ends.
func Start(t testing.TB, client ssh.PublicKey) *Server {
	t.Helper()

	host := NewKey(t)

	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), client.Marshal()) {
				return nil, nil
			}

			return nil, errors.New("unknown key")
		},
	}
	config.AddHostKey(host)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	s := &Server{Addr: l.Addr().String(), HostKey: host.PublicKey(), Shell: "sh", Resizes: make(chan Size, 8)}

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}

			go s.serve(conn, config)
		}
	}()

	return s
}

// Target is a token target for the server, as user pods.
func (s *Server) Target(t testing.TB, command ...string) token.Target {
	t.Helper()

	host, p, err := net.SplitHostPort(s.Addr)
	if err != nil {
		t.Fatal(err)
	}

	port, _ := strconv.Atoi(p)

	return token.Target{Host: host, Port: port, User: "pods", HostKey: AuthorizedKey(s.HostKey), Command: command}
}

// PtyRequests are the pty-reqs received so far.
func (s *Server) PtyRequests() []PtyRequest {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]PtyRequest(nil), s.ptys...)
}

func (s *Server) serve(conn net.Conn, config *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()

		return
	}
	defer func() { _ = sc.Close() }()

	go ssh.DiscardRequests(reqs)

	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "")

			continue
		}

		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}

		go s.session(ch, chReqs)
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()

	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p struct {
				Term             string
				Cols, Rows, W, H uint32
				Modes            string
			}
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				_ = req.Reply(false, nil)

				continue
			}

			s.mu.Lock()
			s.ptys = append(s.ptys, PtyRequest{Term: p.Term, Size: Size{Cols: int(p.Cols), Rows: int(p.Rows)}})
			s.mu.Unlock()

			_ = req.Reply(true, nil)

		case "window-change":
			var w struct{ Cols, Rows, W, H uint32 }
			if ssh.Unmarshal(req.Payload, &w) == nil {
				select {
				case s.Resizes <- Size{Cols: int(w.Cols), Rows: int(w.Rows)}:
				default:
				}
			}

		case "shell":
			_ = req.Reply(true, nil)

			go echoShell(ch)

		case "exec":
			var e struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &e); err != nil {
				_ = req.Reply(false, nil)

				continue
			}

			_ = req.Reply(true, nil)

			go s.exec(ch, e.Command)

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func exitStatus(ch ssh.Channel, code int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
	_ = ch.Close()
}

func echoShell(ch ssh.Channel) {
	sc := bufio.NewScanner(ch)

	for sc.Scan() {
		line := sc.Text()

		if code, ok := strings.CutPrefix(line, "exit "); ok {
			_, _ = ch.Write([]byte("bye\r\n"))

			n, _ := strconv.Atoi(code)
			exitStatus(ch, n)

			return
		}

		_, _ = ch.Write([]byte(line + "\r\n"))
	}

	exitStatus(ch, 0)
}

// exec runs the command the way sshd does: with the login shell's -c.
func (s *Server) exec(ch ssh.Channel, command string) {
	cmd := exec.Command(s.Shell, "-c", command)
	cmd.Stdout = ch
	cmd.Stderr = ch.Stderr()

	// Like sshd, don't wait for the input to end once the command has.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		exitStatus(ch, 127)

		return
	}

	go func() {
		_, _ = io.Copy(stdin, ch)
		_ = stdin.Close()
	}()

	code := 0

	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			_, _ = ch.Stderr().Write([]byte(err.Error()))
			code = 127
		} else {
			code = exit.ExitCode()
		}
	}

	exitStatus(ch, code)
}

// Output collects what a session writes, for a test to wait on.
type Output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *Output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.buf.Write(p)
}

func (o *Output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.buf.String()
}

// WaitFor fails the test unless the output contains s within 5 seconds.
func (o *Output) WaitFor(t testing.TB, s string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for !strings.Contains(o.String(), s) {
		if time.Now().After(deadline) {
			t.Fatalf("output %q never contained %q", o.String(), s)
		}

		time.Sleep(10 * time.Millisecond)
	}
}
