package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	h := NewPIIHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return slog.New(h), &buf
}

func TestPIIBlocklistedKeysRedacted(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("test",
		slog.String("email", "user@example.com"),
		slog.String("password", "secret123"),
		slog.String("token", "abc"),
	)
	out := buf.String()
	if strings.Contains(out, "user@example.com") {
		t.Fatalf("email value leaked: %s", out)
	}
	if strings.Contains(out, "secret123") {
		t.Fatalf("password value leaked: %s", out)
	}
	if !strings.Contains(out, redacted) {
		t.Fatalf("expected [REDACTED] in output: %s", out)
	}
}

func TestPIIAllowedFieldsPassThrough(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("test",
		slog.String("user_id", "uuid-123"),
		slog.String("username", "alice"),
	)
	out := buf.String()
	if !strings.Contains(out, "uuid-123") {
		t.Fatalf("user_id missing: %s", out)
	}
	if !strings.Contains(out, "alice") {
		t.Fatalf("username missing: %s", out)
	}
}

func TestPIINestedGroupsRedacted(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("test", slog.Group("req", slog.String("email", "a@b.com")))
	out := buf.String()
	if strings.Contains(out, "a@b.com") {
		t.Fatalf("nested email leaked: %s", out)
	}
}

func TestPIIEmailInFreeFormStringRedacted(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("test", slog.String("detail", "failed for user@example.com"))
	out := buf.String()
	if strings.Contains(out, "user@example.com") {
		t.Fatalf("email in free-form string leaked: %s", out)
	}
}

func TestPIIJWTLikeStringRedacted(t *testing.T) {
	logger, buf := captureLogger()
	jwt := "eyJhbGciOiJIUzI1NiJ9.payload.sig"
	logger.Info("test", slog.String("detail", jwt))
	out := buf.String()
	if strings.Contains(out, jwt) {
		t.Fatalf("jwt leaked: %s", out)
	}
}

func TestPIIErrAttrSanitized(t *testing.T) {
	logger, buf := captureLogger()
	err := errors.New("smtp failed for user@example.com")
	logger.Error("test", Err(err))
	out := buf.String()
	if strings.Contains(out, "user@example.com") {
		t.Fatalf("error email leaked: %s", out)
	}
}

func TestPIIPrefixStrippedForKeys(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("test", slog.String("req_email", "user@example.com"))
	out := buf.String()
	if strings.Contains(out, "user@example.com") {
		t.Fatalf("req_email value leaked: %s", out)
	}
}

func TestPIIHandlerEnabledDelegates(t *testing.T) {
	var buf bytes.Buffer
	h := NewPIIHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	if !h.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("expected error level enabled")
	}
	if h.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("expected info level disabled")
	}
}

func TestParseLevel(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		level slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"INFO", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
	} {
		got, err := ParseLevel(tc.raw)
		if err != nil {
			t.Fatalf("ParseLevel(%q): %v", tc.raw, err)
		}
		if got != tc.level {
			t.Fatalf("ParseLevel(%q) = %v want %v", tc.raw, got, tc.level)
		}
	}
	if _, err := ParseLevel("trace"); err == nil {
		t.Fatal("expected error for invalid level")
	}
}

func TestPIIMessageEmailRedacted(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("failed for user@example.com")
	out := buf.String()
	if strings.Contains(out, "user@example.com") {
		t.Fatalf("email in message leaked: %s", out)
	}
}

func TestPIIDSNRedacted(t *testing.T) {
	logger, buf := captureLogger()
	dsn := "postgres://alice:s3cret@localhost:5432/networth"
	logger.Info("db ping failed", slog.String("error", dsn))
	out := buf.String()
	if strings.Contains(out, dsn) || strings.Contains(out, "s3cret") {
		t.Fatalf("dsn leaked: %s", out)
	}
}

func TestPIIJSONOutputStructure(t *testing.T) {
	logger, buf := captureLogger()
	logger.Info("hello", UserID("id-1"))
	if err := json.Unmarshal(buf.Bytes(), &map[string]any{}); err != nil {
		t.Fatalf("invalid json: %v output=%s", err, buf.String())
	}
}
