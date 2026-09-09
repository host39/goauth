package limiter

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/redis/go-redis/v9"
)

const (
	redisOpTimeout      = 2 * time.Second
	redisConnectTimeout = 3 * time.Second

	incrExpireScript = `
local n = redis.call('INCR', KEYS[1])
if n == 1 or redis.call('PTTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return n
`
)

// RedisClient is the subset of go-redis used by Redis-backed limiters.
type RedisClient interface {
	Eval(ctx context.Context, script string, keys []string, args ...interface{}) *redis.Cmd
	Incr(ctx context.Context, key string) *redis.IntCmd
	Expire(ctx context.Context, key string, expiration time.Duration) *redis.BoolCmd
	Exists(ctx context.Context, keys ...string) *redis.IntCmd
	Get(ctx context.Context, key string) *redis.StringCmd
	Set(ctx context.Context, key string, value any, expiration time.Duration) *redis.StatusCmd
	SetNX(ctx context.Context, key string, value any, expiration time.Duration) *redis.BoolCmd
	Del(ctx context.Context, keys ...string) *redis.IntCmd
}

// Connect opens a Redis-protocol client from KVSTORE_URL (redis://...) or host:port.
func Connect(redisURL string) (*redis.Client, error) {
	opt, err := redis.ParseURL(redisURL)
	if err != nil {
		opt = &redis.Options{Addr: redisURL}
	}
	client := redis.NewClient(opt)
	ctx, cancel := context.WithTimeout(context.Background(), redisConnectTimeout)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis: %w", err)
	}
	return client, nil
}

func incrWithExpire(
	ctx context.Context,
	client RedisClient,
	key string,
	window time.Duration,
) (int64, error) {
	seconds := int64(window / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return client.Eval(ctx, incrExpireScript, []string{key}, seconds).Int64()
}

// RedisRateLimiter shares a fixed window counter across processes.
type RedisRateLimiter struct {
	client RedisClient
	limit  int
	window time.Duration
	prefix string
}

// NewRedisRateLimiter constructs a Redis-backed rate limiter.
func NewRedisRateLimiter(client RedisClient, limit int, window time.Duration) *RedisRateLimiter {
	return &RedisRateLimiter{
		client: client,
		limit:  limit,
		window: window,
		prefix: "goauth:ratelimit:",
	}
}

// Allow increments the counter for key and reports whether under limit.
func (rl *RedisRateLimiter) Allow(key string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	redisKey := rl.prefix + key
	n, err := incrWithExpire(ctx, rl.client, redisKey, rl.window)
	if err != nil {
		// Fail open on Redis blips so auth remains available.
		slog.Default().Warn("goauth.redis.rate-limit.failed-open", logging.Err(err))
		return true
	}
	return n <= int64(rl.limit)
}

// RedisPasswordLockout shares password lockout state in Redis.
type RedisPasswordLockout struct {
	client RedisClient
	max    int
	ttl    time.Duration
	prefix string
}

// NewRedisPasswordLockout constructs a Redis-backed password lockout.
func NewRedisPasswordLockout(client RedisClient, maxFailures int, ttl time.Duration) *RedisPasswordLockout {
	if maxFailures <= 0 {
		maxFailures = defaultPasswordLockoutMax
	}
	if ttl <= 0 {
		ttl = defaultPasswordLockoutTTL
	}
	return &RedisPasswordLockout{
		client: client,
		max:    maxFailures,
		ttl:    ttl,
		prefix: "goauth:pwdlock:",
	}
}

func (l *RedisPasswordLockout) failKey(username string) string {
	return l.prefix + "fail:" + username
}

func (l *RedisPasswordLockout) lockKey(username string) string {
	return l.prefix + "until:" + username
}

// IsLocked reports whether username is locked out.
func (l *RedisPasswordLockout) IsLocked(username string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	n, err := l.client.Exists(ctx, l.lockKey(username)).Result()
	if err != nil {
		return false
	}
	return n > 0
}

// RecordFailure increments failures and sets lockout when threshold is reached.
func (l *RedisPasswordLockout) RecordFailure(username string) {
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	key := l.failKey(username)
	n, err := incrWithExpire(ctx, l.client, key, l.ttl)
	if err != nil {
		return
	}
	if int(n) >= l.max {
		_ = l.client.Set(ctx, l.lockKey(username), "1", l.ttl).Err()
		_ = l.client.Del(ctx, key).Err()
	}
}

// Reset clears failure/lockout keys for username.
func (l *RedisPasswordLockout) Reset(username string) {
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	_ = l.client.Del(ctx, l.failKey(username), l.lockKey(username)).Err()
}

// RedisMFATokenStore stores consumed MFA JTIs in Redis.
type RedisMFATokenStore struct {
	client RedisClient
	prefix string
}

// NewRedisMFATokenStore constructs a Redis-backed MFA token store.
func NewRedisMFATokenStore(client RedisClient) *RedisMFATokenStore {
	return &RedisMFATokenStore{client: client, prefix: "goauth:mfa:jti:"}
}

// IsConsumed reports whether jti was already consumed.
func (s *RedisMFATokenStore) IsConsumed(ctx context.Context, jti string) bool {
	if jti == "" {
		return true
	}
	n, err := s.client.Exists(ctx, s.prefix+jti).Result()
	if err != nil {
		return false
	}
	return n > 0
}

// Consume marks jti used until exp.
func (s *RedisMFATokenStore) Consume(ctx context.Context, jti string, exp time.Time) error {
	if jti == "" {
		return ErrAlreadyConsumed
	}
	ttl := time.Until(exp)
	if ttl <= 0 {
		ttl = defaultMFATokenConsumeTTL
	}
	ok, err := s.client.SetNX(ctx, s.prefix+jti, "1", ttl).Result()
	if err != nil {
		return err
	}
	if !ok {
		return ErrAlreadyConsumed
	}
	return nil
}
