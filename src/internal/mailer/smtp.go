package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/internal/config"
)

const (
	smtpTLSModeStartTLS = "starttls"
	smtpTLSModeSSL      = "ssl"
)

// SMTP sends email through a third-party SMTP server (Gmail, Outlook, etc.).
type SMTP struct {
	host     string
	port     int
	username string
	password string
	from     string
	fromName string
	tlsMode  string
	timeout  time.Duration
}

// NewSMTP builds an SMTP mailer from runtime configuration.
func NewSMTP(cfg config.Config) (*SMTP, error) {
	if strings.TrimSpace(cfg.SMTPHost) == "" {
		return nil, errors.New("mailer: SMTP_HOST is required")
	}
	if strings.TrimSpace(cfg.SMTPFrom) == "" {
		return nil, errors.New("mailer: SMTP_FROM is required when SMTP_HOST is set")
	}

	tlsMode := strings.ToLower(strings.TrimSpace(cfg.SMTPTLSMode))
	if tlsMode == "" {
		tlsMode = smtpTLSModeStartTLS
	}
	switch tlsMode {
	case smtpTLSModeStartTLS, smtpTLSModeSSL:
	default:
		return nil, fmt.Errorf("mailer: SMTP_TLS_MODE must be %q or %q", smtpTLSModeStartTLS, smtpTLSModeSSL)
	}

	port := cfg.SMTPPort
	if port == 0 {
		if tlsMode == smtpTLSModeSSL {
			port = 465
		} else {
			port = 587
		}
	}

	return &SMTP{
		host:     strings.TrimSpace(cfg.SMTPHost),
		port:     port,
		username: cfg.SMTPUsername,
		password: cfg.SMTPPassword,
		from:     strings.TrimSpace(cfg.SMTPFrom),
		fromName: strings.TrimSpace(cfg.SMTPFromName),
		tlsMode:  tlsMode,
		timeout:  30 * time.Second,
	}, nil
}

func (s *SMTP) Enabled() bool { return true }

func (s *SMTP) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateMessage(msg); err != nil {
		return err
	}

	raw, err := buildMessage(s.fromAddress(), msg)
	if err != nil {
		return err
	}

	addr := net.JoinHostPort(s.host, fmt.Sprintf("%d", s.port))
	var auth smtp.Auth
	if s.username != "" || s.password != "" {
		auth = smtp.PlainAuth("", s.username, s.password, s.host)
	}

	switch s.tlsMode {
	case smtpTLSModeSSL:
		return s.sendSSL(ctx, addr, auth, msg.To, raw)
	default:
		return s.sendStartTLS(ctx, addr, auth, msg.To, raw)
	}
}

func (s *SMTP) fromAddress() string {
	if s.fromName == "" {
		return s.from
	}
	return mime.QEncoding.Encode("utf-8", s.fromName) + " <" + s.from + ">"
}

func (s *SMTP) tlsConfig() *tls.Config {
	return &tls.Config{
		ServerName: s.host,
		MinVersion: tls.VersionTLS12,
	}
}

func (s *SMTP) sendStartTLS(ctx context.Context, addr string, auth smtp.Auth, to []string, raw []byte) error {
	dialer := &net.Dialer{Timeout: s.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mailer: connect %s: %w", addr, err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return fmt.Errorf("mailer: smtp client: %w", err)
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); !ok {
		return errors.New("mailer: SMTP server does not support STARTTLS")
	}
	if err := client.StartTLS(s.tlsConfig()); err != nil {
		return fmt.Errorf("mailer: starttls: %w", err)
	}

	if auth != nil {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("mailer: SMTP server does not support AUTH")
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mailer: auth: %w", err)
		}
	}

	return deliverSMTP(client, s.from, to, raw)
}

func (s *SMTP) sendSSL(ctx context.Context, addr string, auth smtp.Auth, to []string, raw []byte) error {
	dialer := &net.Dialer{Timeout: s.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, s.tlsConfig())
	if err != nil {
		return fmt.Errorf("mailer: tls connect %s: %w", addr, err)
	}
	defer conn.Close()

	if err := ctx.Err(); err != nil {
		return err
	}

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return fmt.Errorf("mailer: smtp client: %w", err)
	}
	defer client.Close()

	if auth != nil {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("mailer: SMTP server does not support AUTH")
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mailer: auth: %w", err)
		}
	}

	return deliverSMTP(client, s.from, to, raw)
}

func buildMessage(from string, msg Message) ([]byte, error) {
	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(from)
	b.WriteString("\r\nTo: ")
	b.WriteString(strings.Join(msg.To, ", "))
	b.WriteString("\r\nSubject: ")
	b.WriteString(mime.QEncoding.Encode("utf-8", msg.Subject))
	b.WriteString("\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	b.WriteString(strings.TrimSpace(msg.Body))
	return []byte(b.String()), nil
}
