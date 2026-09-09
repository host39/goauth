package limiter

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

const defaultLoginChallengeTTL = 2 * time.Minute

var (
	// ErrLoginChallengeNotFound is returned when a challenge id is unknown or expired.
	ErrLoginChallengeNotFound = errors.New("login challenge not found")
	// ErrLoginChallengeConsumed is returned when a challenge was already used.
	ErrLoginChallengeConsumed = errors.New("login challenge consumed")
	// ErrLoginChallengeUsernameMismatch is returned when begin is called with a different username.
	ErrLoginChallengeUsernameMismatch = errors.New("login challenge username mismatch")
)

// LoginChallengeState tracks one login ceremony.
type LoginChallengeState struct {
	ID           string
	ExpiresAt    time.Time
	Username     string
	UserID       string
	SRPSalt      string
	SRPVerifier  string
	ClientPublic string
	ServerSecret string
	ServerPublic string
	Consumed     bool
}

// LoginChallengeStore persists short-lived login challenges.
type LoginChallengeStore interface {
	Create(ctx context.Context, ttl time.Duration) (LoginChallengeState, error)
	Get(ctx context.Context, id string) (LoginChallengeState, error)
	BindBegin(ctx context.Context, id string, bind LoginChallengeBind) error
	Consume(ctx context.Context, id string) error
}

// LoginChallengeBind is written at POST /login/begin.
type LoginChallengeBind struct {
	Username     string
	UserID       string
	SRPSalt      string
	SRPVerifier  string
	ClientPublic string
	ServerSecret string
	ServerPublic string
}

// MemoryLoginChallengeStore is a process-local challenge store.
type MemoryLoginChallengeStore struct {
	mu    sync.Mutex
	items map[string]LoginChallengeState
}

// NewMemoryLoginChallengeStore constructs an in-memory login challenge store.
func NewMemoryLoginChallengeStore() *MemoryLoginChallengeStore {
	return &MemoryLoginChallengeStore{items: make(map[string]LoginChallengeState)}
}

func (s *MemoryLoginChallengeStore) Create(_ context.Context, ttl time.Duration) (LoginChallengeState, error) {
	if ttl <= 0 {
		ttl = defaultLoginChallengeTTL
	}
	now := time.Now().UTC()
	ch := LoginChallengeState{
		ID:        uuid.NewString(),
		ExpiresAt: now.Add(ttl),
	}
	s.mu.Lock()
	s.evictExpired()
	s.items[ch.ID] = ch
	s.mu.Unlock()
	return ch, nil
}

func (s *MemoryLoginChallengeStore) Get(_ context.Context, id string) (LoginChallengeState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.items[id]
	if !ok || time.Now().UTC().After(ch.ExpiresAt) {
		return LoginChallengeState{}, ErrLoginChallengeNotFound
	}
	if ch.Consumed {
		return LoginChallengeState{}, ErrLoginChallengeConsumed
	}
	return ch, nil
}

func (s *MemoryLoginChallengeStore) BindBegin(_ context.Context, id string, bind LoginChallengeBind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.items[id]
	if !ok || time.Now().UTC().After(ch.ExpiresAt) {
		return ErrLoginChallengeNotFound
	}
	if ch.Consumed {
		return ErrLoginChallengeConsumed
	}
	if ch.Username != "" && ch.Username != bind.Username {
		return ErrLoginChallengeUsernameMismatch
	}
	ch.Username = bind.Username
	ch.UserID = bind.UserID
	ch.SRPSalt = bind.SRPSalt
	ch.SRPVerifier = bind.SRPVerifier
	ch.ClientPublic = bind.ClientPublic
	ch.ServerSecret = bind.ServerSecret
	ch.ServerPublic = bind.ServerPublic
	s.items[id] = ch
	return nil
}

func (s *MemoryLoginChallengeStore) Consume(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.items[id]
	if !ok || time.Now().UTC().After(ch.ExpiresAt) {
		return ErrLoginChallengeNotFound
	}
	if ch.Consumed {
		return ErrLoginChallengeConsumed
	}
	ch.Consumed = true
	s.items[id] = ch
	return nil
}

func (s *MemoryLoginChallengeStore) evictExpired() {
	now := time.Now().UTC()
	for id, ch := range s.items {
		if now.After(ch.ExpiresAt) {
			delete(s.items, id)
		}
	}
}
