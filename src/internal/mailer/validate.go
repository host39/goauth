package mailer

import (
	"errors"
	"fmt"
	"net/smtp"
	"strings"
)

func validateMessage(msg Message) error {
	if len(msg.To) == 0 {
		return errors.New("mailer: at least one recipient is required")
	}
	if strings.TrimSpace(msg.Subject) == "" {
		return errors.New("mailer: subject is required")
	}
	if strings.TrimSpace(msg.Body) == "" {
		return errors.New("mailer: body is required")
	}
	return nil
}

func deliverSMTP(client *smtp.Client, from string, to []string, raw []byte) error {
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("mailer: mail from: %w", err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(strings.TrimSpace(rcpt)); err != nil {
			return fmt.Errorf("mailer: rcpt %s: %w", rcpt, err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("mailer: data: %w", err)
	}
	if _, err := w.Write(raw); err != nil {
		_ = w.Close()
		return fmt.Errorf("mailer: write message: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mailer: close data: %w", err)
	}
	return client.Quit()
}
