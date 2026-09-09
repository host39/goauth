package auth

import (
	"net"
	"net/http"
	"time"

	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/limiter"
)

const (
	AuthRateLimit    = 20
	AuthRateWindow   = time.Minute
	maxJSONBodyBytes = 64 << 10 // 64 KiB
)

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) rateLimitAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.authLimiter.Allow(clientIP(r)) {
		return true
	}
	s.log(r).Warn("goauth.http.rate-limit.limited")
	writeError(w, http.StatusTooManyRequests, "too many requests")
	return false
}

func defaultSecurityStores(cfg config.Config) SecurityStores {
	limit := cfg.AuthRateLimit
	if limit < 1 {
		limit = AuthRateLimit
	}
	window := cfg.AuthRateWindow
	if window <= 0 {
		window = AuthRateWindow
	}
	maxFailures := cfg.MFAMaxFailures
	lockoutTTL := cfg.MFALockoutTTL
	return SecurityStores{
		RateLimiter:     limiter.NewMemoryRateLimiter(limit, window),
		PasswordLockout: limiter.NewMemoryPasswordLockout(maxFailures, lockoutTTL),
		MFATokens:       limiter.NewMemoryMFATokenStore(),
		LoginChallenges: limiter.NewMemoryLoginChallengeStore(),
	}
}
