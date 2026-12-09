package token

import (
	"sync"
	"time"
)

// Seen remembers the jtis already used, so each token opens one session. A
// jti is forgotten once its token would be refused as expired anyway.
type Seen struct {
	mu     sync.Mutex
	expiry map[string]time.Time
}

// NewSeen returns an empty set.
func NewSeen() *Seen {
	return &Seen{expiry: make(map[string]time.Time)}
}

// Accept records the claims' jti and reports nil the first time it sees it,
// and ErrReused after that, until it expires.
func (s *Seen) Accept(c Claims, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for jti, until := range s.expiry {
		if now.After(until) {
			delete(s.expiry, jti)
		}
	}

	if _, ok := s.expiry[c.JTI]; ok {
		return ErrReused
	}

	s.expiry[c.JTI] = c.Expiry().Add(Skew)

	return nil
}

// Len is the number of jtis remembered.
func (s *Seen) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.expiry)
}
