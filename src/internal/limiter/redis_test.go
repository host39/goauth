package limiter

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestRedisStores(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{
		Addr:         mr.Addr(),
		DialTimeout:  time.Second,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
	})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("redis ping: %v", err)
	}

	rl := NewRedisRateLimiter(client, 2, time.Minute)
	if !rl.Allow("ip") || !rl.Allow("ip") {
		t.Fatal("expected first two allows")
	}
	if rl.Allow("ip") {
		t.Fatal("expected third allow to fail")
	}

	lock := NewRedisPasswordLockout(client, 2, time.Minute)
	lock.RecordFailure("alice")
	if lock.IsLocked("alice") {
		t.Fatal("expected unlocked")
	}
	lock.RecordFailure("alice")
	if !lock.IsLocked("alice") {
		t.Fatal("expected locked")
	}
	lock.Reset("alice")
	if lock.IsLocked("alice") {
		t.Fatal("expected unlocked after reset")
	}

	store := NewRedisMFATokenStore(client)
	ctx := context.Background()
	exp := time.Now().Add(time.Minute)
	if err := store.Consume(ctx, "jti-1", exp); err != nil {
		t.Fatal(err)
	}
	if !store.IsConsumed(ctx, "jti-1") {
		t.Fatal("expected consumed")
	}
	if err := store.Consume(ctx, "jti-1", exp); err != ErrAlreadyConsumed {
		t.Fatalf("got %v", err)
	}
}

func TestRedisIncrExpireHealsMissingTTL(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{
		Addr:         mr.Addr(),
		DialTimeout:  time.Second,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
	})
	t.Cleanup(func() { _ = client.Close() })

	stuckKey := "goauth:ratelimit:stuck"
	mr.Set(stuckKey, "5")

	rl := NewRedisRateLimiter(client, 10, time.Minute)
	if !rl.Allow("stuck") {
		t.Fatal("expected allow under limit")
	}
	if mr.TTL(stuckKey) <= 0 {
		t.Fatal("expected TTL to be set on stuck key")
	}
}
