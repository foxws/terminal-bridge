package session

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

// sshServer is an SSH server in the test's process. Its shell echoes each
// line back and exits with N on "exit N". A command runs with the shell
// named in Shell, as sshd runs it with the user's login shell.
type sshServer struct {
	Addr    string
	HostKey ssh.PublicKey
	Shell   string

	mu      sync.Mutex
	ptys    []ptyRequest
	resizes chan Size
}

type ptyRequest struct {
	Term string
	Size Size
}

func newKey(t *testing.T) ssh.Signer {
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

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// startServer accepts the client key and runs until the test ends.
func startServer(t *testing.T, client ssh.PublicKey) *sshServer {
	t.Helper()

	host := newKey(t)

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

	s := &sshServer{Addr: l.Addr().String(), HostKey: host.PublicKey(), Shell: "sh", resizes: make(chan Size, 8)}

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

func (s *sshServer) target(t *testing.T, command ...string) token.Target {
	t.Helper()

	host, p, err := net.SplitHostPort(s.Addr)
	if err != nil {
		t.Fatal(err)
	}

	port, _ := strconv.Atoi(p)

	return token.Target{Host: host, Port: port, User: "pods", HostKey: authorizedKey(s.HostKey), Command: command}
}

func (s *sshServer) ptyRequests() []ptyRequest {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]ptyRequest(nil), s.ptys...)
}

func (s *sshServer) serve(conn net.Conn, config *ssh.ServerConfig) {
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

func (s *sshServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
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
			s.ptys = append(s.ptys, ptyRequest{Term: p.Term, Size: Size{Cols: int(p.Cols), Rows: int(p.Rows)}})
			s.mu.Unlock()

			_ = req.Reply(true, nil)

		case "window-change":
			var w struct{ Cols, Rows, W, H uint32 }
			if ssh.Unmarshal(req.Payload, &w) == nil {
				s.resizes <- Size{Cols: int(w.Cols), Rows: int(w.Rows)}
			}

		case "shell":
			_ = req.Reply(true, nil)

			go s.echoShell(ch)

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

func (s *sshServer) echoShell(ch ssh.Channel) {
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
func (s *sshServer) exec(ch ssh.Channel, command string) {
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

// output collects what Run writes, for a test to wait on.
type output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.buf.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.buf.String()
}

func (o *output) waitFor(t *testing.T, s string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for !strings.Contains(o.String(), s) {
		if time.Now().After(deadline) {
			t.Fatalf("output %q never contained %q", o.String(), s)
		}

		time.Sleep(10 * time.Millisecond)
	}
}
