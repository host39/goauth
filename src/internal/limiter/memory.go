package limiter

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrAlreadyConsumed is returned when an MFA challenge JTI was already used.
var ErrAlreadyConsumed = errors.New("mfa token already consumed")

const (
	defaultPasswordLockoutMax = 5
	defaultPasswordLockoutTTL = 15 * time.Minute
	defaultMFATokenConsumeTTL = time.Minute
)

// RateLimiter limits requests by opaque key (typically client IP).
type RateLimiter interface {
	Allow(key string) bool
}

// PasswordLockout tracks failed password attempts by username.
type PasswordLockout interface {
	IsLocked(username string) bool
	RecordFailure(username string)
	Reset(username string)
}

// MFATokenStore burns MFA challenge JWT IDs (jti) after successful use.
type MFATokenStore interface {
	IsConsumed(ctx context.Context, jti string) bool
	Consume(ctx context.Context, jti string, exp time.Time) error
}

// MemoryRateLimiter is a process-local sliding-window limiter.
type MemoryRateLimiter struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	limit  int
	window time.Duration
}

// NewMemoryRateLimiter constructs an in-memory rate limiter.
func NewMemoryRateLimiter(limit int, window time.Duration) *MemoryRateLimiter {
	return &MemoryRateLimiter{
		hits:   make(map[string][]time.Time),
		limit:  limit,
		window: window,
	}
}

// Allow reports whether key is under the configured limit.
func (rl *MemoryRateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.window)
	times := rl.hits[key]
	filtered := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) == 0 {
		delete(rl.hits, key)
	} else {
		rl.hits[key] = filtered
	}
	if len(rl.hits) > 1024 {
		for k, ts := range rl.hits {
			alive := false
			for _, t := range ts {
				if t.After(cutoff) {
					alive = true
					break
				}
			}
			if !alive {
				delete(rl.hits, k)
			}
		}
	}
	if len(filtered) >= rl.limit {
		return false
	}
	rl.hits[key] = append(filtered, now)
	return true
}

// MemoryPasswordLockout is a process-local lockout tracker.
type MemoryPasswordLockout struct {
	mu       sync.Mutex
	failures map[string]int
	locked   map[string]time.Time
	max      int
	ttl      time.Duration
}

// NewMemoryPasswordLockout constructs an in-memory password lockout.
func NewMemoryPasswordLockout(maxFailures int, ttl time.Duration) *MemoryPasswordLockout {
	if maxFailures <= 0 {
		maxFailures = defaultPasswordLockoutMax
	}
	if ttl <= 0 {
		ttl = defaultPasswordLockoutTTL
	}
	return &MemoryPasswordLockout{
		failures: make(map[string]int),
		locked:   make(map[string]time.Time),
		max:      maxFailures,
		ttl:      ttl,
	}
}

// IsLocked reports whether username is currently locked out.
func (l *MemoryPasswordLockout) IsLocked(username string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	until, ok := l.locked[username]
	if !ok {
		return false
	}
	if time.Now().Before(until) {
		return true
	}
	delete(l.locked, username)
	delete(l.failures, username)
	return false
}

// RecordFailure increments failures and locks when threshold is reached.
func (l *MemoryPasswordLockout) RecordFailure(username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failures[username]++
	if l.failures[username] >= l.max {
		l.locked[username] = time.Now().Add(l.ttl)
		l.failures[username] = 0
	}
}

// Reset clears failure/lockout state for username.
func (l *MemoryPasswordLockout) Reset(username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, username)
	delete(l.locked, username)
}

// MemoryMFATokenStore is a process-local consumed-JTI set with TTL eviction.
type MemoryMFATokenStore struct {
	mu   sync.Mutex
	used map[string]time.Time
}

// NewMemoryMFATokenStore constructs an in-memory MFA token store.
func NewMemoryMFATokenStore() *MemoryMFATokenStore {
	return &MemoryMFATokenStore{used: make(map[string]time.Time)}
}

// IsConsumed reports whether jti was already consumed.
func (s *MemoryMFATokenStore) IsConsumed(_ context.Context, jti string) bool {
	if jti == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictLocked(time.Now())
	exp, ok := s.used[jti]
	return ok && time.Now().Before(exp)
}

// Consume marks jti as used until exp. Returns ErrAlreadyConsumed if already used.
func (s *MemoryMFATokenStore) Consume(_ context.Context, jti string, exp time.Time) error {
	if jti == "" {
		return ErrAlreadyConsumed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.evictLocked(now)
	if until, ok := s.used[jti]; ok && now.Before(until) {
		return ErrAlreadyConsumed
	}
	if exp.Before(now) {
		exp = now.Add(defaultMFATokenConsumeTTL)
	}
	s.used[jti] = exp
	return nil
}

func (s *MemoryMFATokenStore) evictLocked(now time.Time) {
	for k, exp := range s.used {
		if !now.Before(exp) {
			delete(s.used, k)
		}
	}
}
