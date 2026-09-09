package mailer

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// Console prints outbound email to stdout for local development.
// Uses fmt/os directly so the PII log handler does not redact content.
type Console struct{}

func (Console) Enabled() bool { return true }

func (Console) Send(_ context.Context, msg Message) error {
	if err := validateMessage(msg); err != nil {
		return err
	}

	fmt.Fprintln(os.Stdout, "--- outbound email ---")
	fmt.Fprintf(os.Stdout, "To: %s\n", strings.Join(msg.To, ", "))
	fmt.Fprintf(os.Stdout, "Subject: %s\n", msg.Subject)
	fmt.Fprintln(os.Stdout, strings.TrimSpace(msg.Body))
	fmt.Fprintln(os.Stdout, "--- end outbound email ---")
	return nil
}
