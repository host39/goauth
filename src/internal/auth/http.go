package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/internal/username"
	"github.com/google/uuid"
)

type requestIDContextKey struct{}

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func resolveRequestID(header string) string {
	if requestIDPattern.MatchString(header) {
		return header
	}
	return uuid.NewString()
}

func (s *Server) log(r *http.Request) *slog.Logger {
	id, _ := r.Context().Value(requestIDContextKey{}).(string)
	if id == "" {
		return s.logger
	}
	return s.logger.With(logging.RequestID(id))
}

func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (repository.User, bool) {
	user, _, ok := s.requireUserClaims(w, r)
	return user, ok
}

func (s *Server) requireUserClaims(w http.ResponseWriter, r *http.Request) (repository.User, *token.Claims, bool) {
	claims, err := s.bearerClaims(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return repository.User{}, nil, false
	}
	user, err := s.users.GetByID(r.Context(), claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return repository.User{}, nil, false
	}
	return user, claims, true
}

// requireAAL2Silent reports whether the access token has acr=aal2 when MFA is enabled.
func (s *Server) requireAAL2Silent(user repository.User, claims *token.Claims) bool {
	if !user.MFAEnabled {
		return true
	}
	return claims != nil && claims.ACR == token.ACRAAL2
}

// requireAAL2 ensures the access token has acr=aal2 when the user has MFA enabled.
func (s *Server) requireAAL2(w http.ResponseWriter, r *http.Request, user repository.User, claims *token.Claims) bool {
	if s.requireAAL2Silent(user, claims) {
		return true
	}
	writeError(w, http.StatusUnauthorized, "mfa step-up required")
	return false
}

func (s *Server) requireAdminAAL2(w http.ResponseWriter, r *http.Request, roles ...string) (repository.User, *token.Claims, bool) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return repository.User{}, nil, false
	}
	if !slices.Contains(roles, user.Role) {
		writeError(w, http.StatusForbidden, "forbidden")
		return repository.User{}, nil, false
	}
	if !s.requireAAL2(w, r, user, claims) {
		return repository.User{}, nil, false
	}
	return user, claims, true
}

func (s *Server) bearerClaims(r *http.Request) (*token.Claims, error) {
	tokenStr, err := extractBearerToken(r)
	if err != nil {
		return nil, err
	}
	claims, err := s.tokens.ParseAccess(tokenStr)
	if err == nil {
		return claims, nil
	}
	if _, mfaErr := s.tokens.ParseMFAToken(tokenStr); mfaErr == nil {
		return nil, errors.New("mfa token not valid for this endpoint")
	}
	return nil, err
}

func extractBearerToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", errors.New("missing authorization")
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return "", errors.New("invalid authorization")
	}
	tokenStr := strings.TrimSpace(h[len(prefix):])
	if tokenStr == "" {
		return "", errors.New("invalid authorization")
	}
	return tokenStr, nil
}

func validateRegister(name, password, appEnv string) error {
	if err := username.Validate(name); err != nil {
		return err
	}
	return token.ValidatePassword(password, appEnv)
}

func (s *Server) validatePassword(password string) error {
	return token.ValidatePassword(password, s.cfg.AppEnv)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

type apiSuccess struct {
	Data   any   `json:"data"`
	Errors []any `json:"errors"`
}

type listEnvelope struct {
	Items any `json:"items"`
	Total int `json:"total"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusOK || status == http.StatusCreated {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSuccess(w http.ResponseWriter, status int, data any) {
	writeJSON(w, status, apiSuccess{Data: data, Errors: []any{}})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"details": msg})
}

func (s *Server) writeInternalError(w http.ResponseWriter, r *http.Request, clientMsg string, err error, attrs ...any) {
	if err != nil {
		attrs = append(attrs, logging.Err(err))
	}
	s.log(r).Error("goauth.http.handler.failed", attrs...)
	writeError(w, http.StatusInternalServerError, clientMsg)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestID := resolveRequestID(r.Header.Get("X-Request-Id"))
		w.Header().Set("X-Request-Id", requestID)
		r = r.WithContext(context.WithValue(r.Context(), requestIDContextKey{}, requestID))

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		s.logger.Info("goauth.http.request.completed",
			logging.RequestID(requestID),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.status),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
		)
	})
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	allowAll := len(s.cors) == 1 && s.cors[0] == "*"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")

		origin := r.Header.Get("Origin")
		if allowAll {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else if origin != "" && slices.Contains(s.cors, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-Id")
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-Id")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
