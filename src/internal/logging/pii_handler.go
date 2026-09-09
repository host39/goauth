package logging

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

var (
	emailPattern = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	jwtPrefix    = "eyJ"
)

var sensitiveKeys = map[string]struct{}{
	"password":               {},
	"password_hash":          {},
	"token":                  {},
	"access_token":           {},
	"refresh_token":          {},
	"mfa_token":              {},
	"recovery_code":          {},
	"code":                   {},
	"secret":                 {},
	"totp_secret":            {},
	"authorization":          {},
	"cookie":                 {},
	"smtp_password":          {},
	"postgres_password":      {},
	"email":                  {},
	"recovery_email":         {},
	"recipient":              {},
	"to":                     {},
	"from":                   {},
	"body":                   {},
	"subject":                {},
	"totp_secret_ciphertext": {},
	"totp_secret_nonce":      {},
	"recovery_email_hash":    {},
	"e2ee_name":              {},
	"wrap_blob":              {},
	"e2ee_slots":             {},
	"phrase":                 {},
	"mnemonic":               {},
	"recovery_phrase_secret": {},
	"credential_id":          {},
	"public_key":             {},
	"session_data":           {},
}

// PIIHandler wraps a slog.Handler and redacts sensitive attribute keys and values.
type PIIHandler struct {
	inner slog.Handler
}

// NewPIIHandler returns a handler that sanitizes records before writing.
func NewPIIHandler(inner slog.Handler) *PIIHandler {
	return &PIIHandler{inner: inner}
}

func (h *PIIHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *PIIHandler) Handle(ctx context.Context, r slog.Record) error {
	attrs := make([]slog.Attr, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, redactAttr(a))
		return true
	})
	message := r.Message
	if shouldRedactString(message) {
		message = redacted
	}
	r2 := slog.NewRecord(r.Time, r.Level, message, r.PC)
	r2.AddAttrs(attrs...)
	return h.inner.Handle(ctx, r2)
}

func (h *PIIHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	sanitized := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		sanitized[i] = redactAttr(a)
	}
	return &PIIHandler{inner: h.inner.WithAttrs(sanitized)}
}

func (h *PIIHandler) WithGroup(name string) slog.Handler {
	return &PIIHandler{inner: h.inner.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	if isSensitiveKey(a.Key) {
		return slog.String(a.Key, redacted)
	}
	if a.Value.Kind() == slog.KindGroup {
		g := a.Value.Group()
		for i := range g {
			g[i] = redactAttr(g[i])
		}
		a.Value = slog.GroupValue(g...)
		return a
	}
	if a.Value.Kind() == slog.KindString {
		if shouldRedactString(a.Value.String()) {
			return slog.String(a.Key, redacted)
		}
	}
	if a.Value.Kind() == slog.KindAny {
		if err, ok := a.Value.Any().(error); ok && err != nil {
			if shouldRedactString(err.Error()) {
				return slog.String(a.Key, redacted)
			}
		}
	}
	return a
}

func isSensitiveKey(key string) bool {
	normalized := normalizeKey(key)
	_, ok := sensitiveKeys[normalized]
	return ok
}

func normalizeKey(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	for _, prefix := range []string{"req_", "user_"} {
		if strings.HasPrefix(k, prefix) {
			k = strings.TrimPrefix(k, prefix)
		}
	}
	return k
}

func shouldRedactString(s string) bool {
	if strings.Contains(s, "@") && emailPattern.MatchString(s) {
		return true
	}
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		return true
	}
	if strings.HasPrefix(s, jwtPrefix) {
		return true
	}
	if strings.HasPrefix(strings.ToLower(s), "bearer ") {
		return true
	}
	return false
}
