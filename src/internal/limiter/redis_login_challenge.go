package limiter

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// RedisLoginChallengeStore stores login challenges in Redis.
type RedisLoginChallengeStore struct {
	client RedisClient
	prefix string
}

// NewRedisLoginChallengeStore constructs a Redis-backed login challenge store.
func NewRedisLoginChallengeStore(client RedisClient) *RedisLoginChallengeStore {
	return &RedisLoginChallengeStore{client: client, prefix: "goauth:login:challenge:"}
}

func (s *RedisLoginChallengeStore) Create(ctx context.Context, ttl time.Duration) (LoginChallengeState, error) {
	if ttl <= 0 {
		ttl = defaultLoginChallengeTTL
	}
	now := time.Now().UTC()
	ch := LoginChallengeState{
		ID:        uuid.NewString(),
		ExpiresAt: now.Add(ttl),
	}
	if err := s.save(ctx, ch, ttl); err != nil {
		return LoginChallengeState{}, err
	}
	return ch, nil
}

func (s *RedisLoginChallengeStore) Get(ctx context.Context, id string) (LoginChallengeState, error) {
	ctx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	raw, err := s.client.Get(ctx, s.prefix+id).Result()
	if err != nil {
		return LoginChallengeState{}, ErrLoginChallengeNotFound
	}
	var ch LoginChallengeState
	if err := json.Unmarshal([]byte(raw), &ch); err != nil {
		return LoginChallengeState{}, ErrLoginChallengeNotFound
	}
	if time.Now().UTC().After(ch.ExpiresAt) {
		return LoginChallengeState{}, ErrLoginChallengeNotFound
	}
	if ch.Consumed {
		return LoginChallengeState{}, ErrLoginChallengeConsumed
	}
	return ch, nil
}

func (s *RedisLoginChallengeStore) BindBegin(ctx context.Context, id string, bind LoginChallengeBind) error {
	ch, err := s.Get(ctx, id)
	if err != nil {
		return err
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
	ttl := time.Until(ch.ExpiresAt)
	if ttl <= 0 {
		return ErrLoginChallengeNotFound
	}
	return s.save(ctx, ch, ttl)
}

func (s *RedisLoginChallengeStore) Consume(ctx context.Context, id string) error {
	ch, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	ch.Consumed = true
	ttl := time.Until(ch.ExpiresAt)
	if ttl <= 0 {
		ttl = time.Minute
	}
	return s.save(ctx, ch, ttl)
}

func (s *RedisLoginChallengeStore) save(ctx context.Context, ch LoginChallengeState, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	raw, err := json.Marshal(ch)
	if err != nil {
		return err
	}
	return s.client.Set(ctx, s.prefix+ch.ID, raw, ttl).Err()
}
