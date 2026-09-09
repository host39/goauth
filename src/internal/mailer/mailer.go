package mailer

import (
	"context"
	"errors"
)

// ErrDisabled is returned when outbound email is not configured.
var ErrDisabled = errors.New("mailer: outbound email is not configured")

// Message is a single outbound email.
type Message struct {
	To      []string
	Subject string
	Body    string
}

// Mailer sends outbound email.
type Mailer interface {
	Enabled() bool
	Send(ctx context.Context, msg Message) error
}
