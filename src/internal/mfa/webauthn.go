package mfa

import (
	"fmt"

	"github.com/go-webauthn/webauthn/webauthn"
)

// NewWebAuthn constructs a WebAuthn relying party from display name, RP ID, and origins.
func NewWebAuthn(rpDisplayName, rpID string, origins []string) (*webauthn.WebAuthn, error) {
	w, err := webauthn.New(&webauthn.Config{
		RPDisplayName: rpDisplayName,
		RPID:          rpID,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn config: %w", err)
	}
	return w, nil
}
