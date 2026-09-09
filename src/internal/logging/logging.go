// Package logging provides JSON structured logging to stdout with PII redaction.
//
// Safe fields: user_id, username, role, request_id, method, path, status,
// duration_ms, error (sanitized), template, challenge_id, kind.
// Never log email, recovery_email, passwords, tokens, or request bodies.
package logging

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/atb00ker/goauth/src/internal/config"
)

// New builds a JSON logger writing to os.Stdout with PII-safe handler wrapping.
func New(cfg config.Config) (*slog.Logger, error) {
	level, err := ParseLevel(cfg.LogLevel)
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{
		Level:     level,
		AddSource: cfg.AppEnv == config.AppEnvLocal,
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			switch attr.Key {
			case slog.TimeKey:
				return slog.Attr{Key: "timestamp", Value: attr.Value}
			case slog.MessageKey:
				return slog.Attr{Key: "message", Value: attr.Value}
			case slog.LevelKey:
				if lvl, ok := attr.Value.Any().(slog.Level); ok {
					return slog.String(slog.LevelKey, strings.ToLower(lvl.String()))
				}
			}
			return attr
		},
	}
	base := slog.NewJSONHandler(os.Stdout, opts)
	return slog.New(NewPIIHandler(base)).With(slog.String("service", "goauth")), nil
}

// ParseLevel maps LOG_LEVEL strings to slog levels.
func ParseLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("LOG_LEVEL must be debug, info, warn, or error")
	}
}
