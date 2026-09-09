package mailer

import "context"

// Nop is a mailer that does not send email.
type Nop struct{}

func (Nop) Enabled() bool { return false }

func (Nop) Send(context.Context, Message) error { return ErrDisabled }
