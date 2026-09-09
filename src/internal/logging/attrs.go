package logging

import (
	"log/slog"
)

// UserID logs a user identifier (not PII).
func UserID(id string) slog.Attr {
	return slog.String("user_id", id)
}

// Username logs a username (allowed; not treated as PII).
func Username(name string) slog.Attr {
	return slog.String("username", name)
}

// RequestID logs a per-request correlation id.
func RequestID(id string) slog.Attr {
	return slog.String("request_id", id)
}

// Err logs an error value; the PII handler sanitizes the message if needed.
func Err(err error) slog.Attr {
	return slog.Any("error", err)
}
