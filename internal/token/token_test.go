package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// The secret laravel-terminal's tests sign with (TestCase::Secret).
var secret = []byte("a-test-secret-that-is-long-enough-to-sign")

// issuedAt is when the fixture was issued: IssueTicketTest's
// Date::setTestNow('2026-12-09 12:00:00').
var issuedAt = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T) string {
	t.Helper()

	b, err := os.ReadFile("testdata/laravel-terminal.token")
	if err != nil {
		t.Fatal(err)
	}

	return strings.TrimSpace(string(b))
}

func sign(payload string, key []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(payload))

	return payload + "." + hex.EncodeToString(h.Sum(nil))
}

func signJSON(json string) string {
	return sign(base64.RawURLEncoding.EncodeToString([]byte(json)), secret)
}

// validJSON is the fixture's claims, to vary one at a time.
const validJSON = `{"v":1,"jti":"01KCAMV6P0R3ZJ8W5Q7HXN2T9D","sub":"1","iat":1796817600,"exp":1796817630,` +
	`"target":{"host":"pods.example.com","port":2222,"user":"pods","host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",` +
	`"command":["podman","exec","-it","systemd-web","sh"]},"idle_timeout":900,"max_duration":28800,` +
	`"callback":"http://localhost/terminal-sessions/01KCAMV6P0R3ZJ8W5Q7HXN2T9D/closed"}`

func TestVerifiesLaravelTerminalToken(t *testing.T) {
	c, err := Verify(fixture(t), secret, issuedAt.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	want := Claims{
		V:         1,
		JTI:       "01KCAMV6P0R3ZJ8W5Q7HXN2T9D",
		Sub:       "1",
		IssuedAt:  issuedAt.Unix(),
		ExpiresAt: issuedAt.Add(30 * time.Second).Unix(),
		Target: Target{
			Host:    "pods.example.com",
			Port:    2222,
			User:    "pods",
			HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",
			Command: []string{"podman", "exec", "-it", "systemd-web", "sh"},
		},
		IdleTimeout: 900,
		MaxDuration: 28800,
		Callback:    "http://localhost/terminal-sessions/01KCAMV6P0R3ZJ8W5Q7HXN2T9D/closed",
	}

	if !reflect.DeepEqual(c, want) {
		t.Fatalf("claims:\n got %+v\nwant %+v", c, want)
	}

	if c.Idle() != 15*time.Minute || c.Max() != 8*time.Hour {
		t.Fatalf("durations: %v %v", c.Idle(), c.Max())
	}
}

func TestRefuses(t *testing.T) {
	now := issuedAt.Add(10 * time.Second)
	good := fixture(t)
	payload, mac, _ := strings.Cut(good, ".")

	tests := []struct {
		name  string
		token string
		now   time.Time
		want  error
	}{
		{"another secret", sign(payload, []byte("another-secret-that-is-long-enough-to-sign")), now, ErrSignature},
		{"a changed payload", payload[:10] + "x" + payload[11:] + "." + mac, now, ErrSignature},
		{"an upper-case MAC", payload + "." + strings.ToUpper(mac), now, ErrSignature},
		{"no MAC", payload, now, ErrMalformed},
		{"an empty MAC", payload + ".", now, ErrMalformed},
		{"an empty token", "", now, ErrMalformed},
		{"a token too long", strings.Repeat("a", MaxLength+1), now, ErrMalformed},
		{"padded base64", sign(payload+"==", secret), now, ErrMalformed},
		{"not JSON", signJSON("not json"), now, ErrMalformed},
		{"version 2", signJSON(strings.Replace(validJSON, `"v":1`, `"v":2`, 1)), now, ErrVersion},
		{"no version", signJSON(strings.Replace(validJSON, `"v":1,`, ``, 1)), now, ErrVersion},
		{"after exp and the skew", good, issuedAt.Add(30*time.Second + Skew + time.Second), ErrExpired},
		{"before iat and the skew", good, issuedAt.Add(-Skew - time.Second), ErrNotYet},
		{"no jti", signJSON(strings.Replace(validJSON, `"jti":"01KCAMV6P0R3ZJ8W5Q7HXN2T9D"`, `"jti":""`, 1)), now, ErrInvalid},
		{"no host key", signJSON(strings.Replace(validJSON, `"host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample"`, `"host_key":""`, 1)), now, ErrInvalid},
		{"port 0", signJSON(strings.Replace(validJSON, `"port":2222`, `"port":0`, 1)), now, ErrInvalid},
		{"no idle timeout", signJSON(strings.Replace(validJSON, `"idle_timeout":900`, `"idle_timeout":0`, 1)), now, ErrInvalid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Verify(tt.token, secret, tt.now); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestAcceptsWithinSkew(t *testing.T) {
	good := fixture(t)

	for _, now := range []time.Time{issuedAt.Add(-Skew), issuedAt.Add(30*time.Second + Skew)} {
		if _, err := Verify(good, secret, now); err != nil {
			t.Fatalf("at %v: %v", now, err)
		}
	}
}

func TestRefusesShortSecret(t *testing.T) {
	if _, err := Verify(fixture(t), []byte("too-short"), issuedAt); err == nil {
		t.Fatal("verified with a short secret")
	}
}

func TestIgnoresUnknownClaims(t *testing.T) {
	tok := signJSON(strings.Replace(validJSON, `"v":1,`, `"v":1,"later":true,`, 1))
	if _, err := Verify(tok, secret, issuedAt); err != nil {
		t.Fatal(err)
	}
}

func TestSeenAcceptsOnce(t *testing.T) {
	c, err := Verify(fixture(t), secret, issuedAt)
	if err != nil {
		t.Fatal(err)
	}

	s := NewSeen()

	if err := s.Accept(c, issuedAt); err != nil {
		t.Fatal(err)
	}

	if err := s.Accept(c, issuedAt.Add(time.Second)); !errors.Is(err, ErrReused) {
		t.Fatalf("second use: %v", err)
	}

	// Still remembered for as long as Verify would accept the token.
	if err := s.Accept(c, c.Expiry().Add(Skew)); !errors.Is(err, ErrReused) {
		t.Fatalf("at the end of the skew: %v", err)
	}

	other := c
	other.JTI = "01KCAMV6P0R3ZJ8W5Q7HXN2T9E"
	other.ExpiresAt = c.ExpiresAt + 600

	if err := s.Accept(other, c.Expiry().Add(Skew+time.Second)); err != nil {
		t.Fatal(err)
	}

	if s.Len() != 1 {
		t.Fatalf("an expired jti is still remembered: %d", s.Len())
	}
}

func TestSeenConcurrently(t *testing.T) {
	c, err := Verify(fixture(t), secret, issuedAt)
	if err != nil {
		t.Fatal(err)
	}

	s := NewSeen()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		accepted int
	)

	for range 50 {
		wg.Go(func() {
			if s.Accept(c, issuedAt) == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	if accepted != 1 {
		t.Fatalf("accepted %d times", accepted)
	}
}
