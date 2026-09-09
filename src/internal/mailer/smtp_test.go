package mailer

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/atb00ker/goauth/src/internal/config"
)

func TestNewSMTPRequiresFrom(t *testing.T) {
	_, err := NewSMTP(config.Config{SMTPHost: "smtp.example.com"})
	if err == nil {
		t.Fatal("expected error when SMTP_FROM is missing")
	}
}

func TestNewSMTPInvalidTLSMode(t *testing.T) {
	_, err := NewSMTP(config.Config{
		SMTPHost:    "smtp.example.com",
		SMTPFrom:    "noreply@example.com",
		SMTPTLSMode: "invalid",
	})
	if err == nil {
		t.Fatal("expected error for invalid SMTP_TLS_MODE")
	}
}

func TestBuildMessagePlainText(t *testing.T) {
	raw, err := buildMessage("GoAuth <noreply@example.com>", Message{
		To:      []string{"user@example.com"},
		Subject: "Hello",
		Body:    "Test body",
	})
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}
	msg := string(raw)
	for _, want := range []string{
		"From: GoAuth <noreply@example.com>",
		"To: user@example.com",
		"Subject: Hello",
		"Content-Type: text/plain; charset=UTF-8",
		"Test body",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message missing %q:\n%s", want, msg)
		}
	}
}

func TestNopMailerDisabled(t *testing.T) {
	var m Nop
	if m.Enabled() {
		t.Fatal("expected nop mailer to be disabled")
	}
	if err := m.Send(t.Context(), Message{To: []string{"a@b.com"}, Subject: "x", Body: "y"}); err != ErrDisabled {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestSendStartTLSRequiresExtension(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = conn.Write([]byte("220 localhost ESMTP test\r\n"))

		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
				_, _ = conn.Write([]byte("250-localhost\r\n250 PIPELINING\r\n"))
			case strings.HasPrefix(upper, "QUIT"):
				_, _ = conn.Write([]byte("221 bye\r\n"))
				return
			default:
				_, _ = conn.Write([]byte("250 ok\r\n"))
			}
		}
	}()

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var portNum int
	if _, err := fmt.Sscanf(port, "%d", &portNum); err != nil {
		t.Fatal(err)
	}

	smtp := &SMTP{
		host:    host,
		port:    portNum,
		from:    "noreply@example.com",
		tlsMode: smtpTLSModeStartTLS,
	}
	raw, err := buildMessage("noreply@example.com", Message{
		To:      []string{"user@example.com"},
		Subject: "Test",
		Body:    "Body",
	})
	if err != nil {
		t.Fatal(err)
	}

	err = smtp.sendStartTLS(t.Context(), ln.Addr().String(), nil, []string{"user@example.com"}, raw)
	if err == nil {
		t.Fatal("expected error when STARTTLS is not advertised")
	}
	if !strings.Contains(err.Error(), "does not support STARTTLS") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewFromConfigNopWhenUnset(t *testing.T) {
	m, err := NewFromConfig(config.Config{})
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	if m.Enabled() {
		t.Fatal("expected disabled mailer when SMTP_HOST is unset")
	}
}
