// Package token verifies the tickets laravel-terminal signs and decodes their
// claims. See the terminal-contract skill for the format.
package token

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Version is the only claims version the bridge accepts.
const Version = 1

// Skew is the clock skew allowed between Laravel and the bridge.
const Skew = 5 * time.Second

// MaxLength bounds a token before any work is done on it.
const MaxLength = 8 << 10

// MinSecretLength is the shortest secret Laravel accepts, and so the bridge.
const MinSecretLength = 32

var (
	ErrMalformed = errors.New("token: malformed")
	ErrSignature = errors.New("token: bad signature")
	ErrVersion   = errors.New("token: unsupported version")
	ErrExpired   = errors.New("token: expired")
	ErrNotYet    = errors.New("token: issued in the future")
	ErrInvalid   = errors.New("token: invalid claims")
	ErrReused    = errors.New("token: already used")
)

// Target is where the session connects to.
type Target struct {
	Host    string   `json:"host"`
	Port    int      `json:"port"`
	User    string   `json:"user"`
	HostKey string   `json:"host_key"`
	Command []string `json:"command"`
}

// Claims are a token's contents, trusted once Verify returns them.
type Claims struct {
	V           int    `json:"v"`
	JTI         string `json:"jti"`
	Sub         string `json:"sub"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
	Target      Target `json:"target"`
	IdleTimeout int    `json:"idle_timeout"`
	MaxDuration int    `json:"max_duration"`
	Callback    string `json:"callback"`
}

// Expiry is exp as a time.
func (c Claims) Expiry() time.Time { return time.Unix(c.ExpiresAt, 0) }

// Idle is idle_timeout as a duration.
func (c Claims) Idle() time.Duration { return time.Duration(c.IdleTimeout) * time.Second }

// Max is max_duration as a duration.
func (c Claims) Max() time.Duration { return time.Duration(c.MaxDuration) * time.Second }

// Verify checks the token's MAC, then decodes its claims and checks the
// version and the times. It doesn't check that the jti is new: see Seen.
func Verify(token string, secret []byte, now time.Time) (Claims, error) {
	if len(secret) < MinSecretLength {
		return Claims{}, errors.New("token: secret shorter than 32 bytes")
	}

	if len(token) > MaxLength {
		return Claims{}, ErrMalformed
	}

	payload, mac, ok := strings.Cut(token, ".")
	if !ok || payload == "" || mac == "" {
		return Claims{}, ErrMalformed
	}

	h := hmac.New(sha256.New, secret)
	h.Write([]byte(payload))
	want := hex.EncodeToString(h.Sum(nil))

	if !hmac.Equal([]byte(want), []byte(mac)) {
		return Claims{}, ErrSignature
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Claims{}, ErrMalformed
	}

	var c Claims

	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&c); err != nil {
		return Claims{}, ErrMalformed
	}

	if c.V != Version {
		return Claims{}, ErrVersion
	}

	if now.After(c.Expiry().Add(Skew)) {
		return Claims{}, ErrExpired
	}

	if time.Unix(c.IssuedAt, 0).After(now.Add(Skew)) {
		return Claims{}, ErrNotYet
	}

	if err := c.validate(); err != nil {
		return Claims{}, err
	}

	return c, nil
}

func (c Claims) validate() error {
	switch {
	case c.JTI == "", c.Sub == "", c.Callback == "",
		c.Target.Host == "", c.Target.User == "", c.Target.HostKey == "",
		c.Target.Port < 1, c.Target.Port > 65535,
		c.IdleTimeout < 1, c.MaxDuration < 1:
		return ErrInvalid
	}

	return nil
}
