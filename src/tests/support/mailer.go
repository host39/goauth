package support

import (
	"context"

	"github.com/atb00ker/goauth/src/internal/mailer"
)

type Memory struct {
	Messages []mailer.Message
}

func (m *Memory) Enabled() bool { return true }

func (m *Memory) Send(_ context.Context, msg mailer.Message) error {
	m.Messages = append(m.Messages, msg)
	return nil
}
