package limiter

import (
	"context"
	"testing"
	"time"
)

func TestMemoryRateLimiter(t *testing.T) {
	rl := NewMemoryRateLimiter(2, time.Minute)
	if !rl.Allow("a") || !rl.Allow("a") {
		t.Fatal("expected first two allows")
	}
	if rl.Allow("a") {
		t.Fatal("expected third allow to fail")
	}
	if !rl.Allow("b") {
		t.Fatal("expected other key to allow")
	}
}

func TestMemoryPasswordLockout(t *testing.T) {
	l := NewMemoryPasswordLockout(2, time.Minute)
	if l.IsLocked("u") {
		t.Fatal("expected unlocked")
	}
	l.RecordFailure("u")
	if l.IsLocked("u") {
		t.Fatal("expected unlocked after one failure")
	}
	l.RecordFailure("u")
	if !l.IsLocked("u") {
		t.Fatal("expected locked")
	}
	l.Reset("u")
	if l.IsLocked("u") {
		t.Fatal("expected unlocked after reset")
	}
}

func TestMemoryMFATokenStore(t *testing.T) {
	s := NewMemoryMFATokenStore()
	ctx := context.Background()
	exp := time.Now().Add(time.Minute)
	if s.IsConsumed(ctx, "j1") {
		t.Fatal("expected fresh jti")
	}
	if err := s.Consume(ctx, "j1", exp); err != nil {
		t.Fatal(err)
	}
	if !s.IsConsumed(ctx, "j1") {
		t.Fatal("expected consumed")
	}
	if err := s.Consume(ctx, "j1", exp); err != ErrAlreadyConsumed {
		t.Fatalf("got %v want ErrAlreadyConsumed", err)
	}
}
