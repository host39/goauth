package mailer

import (
	"github.com/atb00ker/goauth/src/internal/config"
)

// NewFromConfig returns an SMTP mailer when SMTP_HOST is set, a console mailer in local
// development when SMTP is unset, otherwise a no-op mailer.
func NewFromConfig(cfg config.Config) (Mailer, error) {
	if !cfg.SMTPEnabled() {
		if cfg.AppEnv == config.AppEnvLocal {
			return Console{}, nil
		}
		return Nop{}, nil
	}
	return NewSMTP(cfg)
}
