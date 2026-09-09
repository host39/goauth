package mailer

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/atb00ker/goauth/src/internal/config"
)

func TestConsoleMailerEnabled(t *testing.T) {
	var c Console
	if !c.Enabled() {
		t.Fatal("expected console mailer to be enabled")
	}
}

func TestConsoleMailerSend(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	var c Console
	sendErr := c.Send(t.Context(), Message{
		To:      []string{"user@example.com"},
		Subject: "Test subject",
		Body:    "Hello world",
	})

	w.Close()
	os.Stdout = old

	if sendErr != nil {
		t.Fatalf("Send: %v", sendErr)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	msg := string(out)
	for _, want := range []string{
		"--- outbound email ---",
		"To: user@example.com",
		"Subject: Test subject",
		"Hello world",
		"--- end outbound email ---",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("output missing %q:\n%s", want, msg)
		}
	}
}

func TestNewFromConfigConsoleWhenLocal(t *testing.T) {
	m, err := NewFromConfig(config.Config{AppEnv: config.AppEnvLocal})
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	if !m.Enabled() {
		t.Fatal("expected enabled console mailer when local and SMTP_HOST unset")
	}
	if _, ok := m.(Console); !ok {
		t.Fatalf("expected Console mailer, got %T", m)
	}
}
