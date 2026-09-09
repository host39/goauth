package logging

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/atb00ker/goauth/src/internal/config"
)

func TestNewLogger(t *testing.T) {
	cfg := config.Config{
		AppEnv:   config.AppEnvLocal,
		LogLevel: "debug",
	}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if logger == nil {
		t.Fatal("expected non-nil logger")
	}
}

func TestNewInvalidLevel(t *testing.T) {
	cfg := config.Config{
		AppEnv:   config.AppEnvLocal,
		LogLevel: "invalid",
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("expected error for invalid LOG_LEVEL")
	}
}

func TestJSONLogSchema(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	cfg := config.Config{
		AppEnv:   config.AppEnvProduction,
		LogLevel: "info",
	}
	logger, err := New(cfg)
	if err != nil {
		os.Stdout = old
		_ = w.Close()
		t.Fatalf("New: %v", err)
	}
	logger.Info("goauth.process.log.completed")
	_ = w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()

	var payload map[string]any
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("json: %v output=%q", err, buf.String())
	}
	if _, ok := payload["timestamp"]; !ok {
		t.Fatalf("missing timestamp: %v", payload)
	}
	if payload["level"] != "info" {
		t.Fatalf("level=%v", payload["level"])
	}
	if payload["message"] != "goauth.process.log.completed" {
		t.Fatalf("message=%v", payload["message"])
	}
	if payload["service"] != "goauth" {
		t.Fatalf("service=%v", payload["service"])
	}
	if _, ok := payload["time"]; ok {
		t.Fatalf("unexpected time key: %v", payload)
	}
	if _, ok := payload["msg"]; ok {
		t.Fatalf("unexpected msg key: %v", payload)
	}
}
