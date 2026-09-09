package auth

import (
	"encoding/json"

	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type webAuthnUser struct {
	user        repository.User
	credentials []webauthn.Credential
}

func newWebAuthnUser(user repository.User, creds []repository.WebAuthnCredential) webAuthnUser {
	wcreds := make([]webauthn.Credential, 0, len(creds))
	for _, c := range creds {
		wcreds = append(wcreds, webauthn.Credential{
			ID:              c.CredentialID,
			PublicKey:       c.PublicKey,
			AttestationType: c.AttestationType,
			Transport:       splitTransport(c.Transport),
			Flags: webauthn.CredentialFlags{
				BackupEligible: c.BackupEligible,
				BackupState:    c.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    c.AAGUID,
				SignCount: c.SignCount,
			},
		})
	}
	return webAuthnUser{user: user, credentials: wcreds}
}

func (u webAuthnUser) WebAuthnID() []byte {
	return []byte(u.user.ID)
}

func (u webAuthnUser) WebAuthnName() string {
	return u.user.Username
}

func (u webAuthnUser) WebAuthnDisplayName() string {
	return u.user.Username
}

func (u webAuthnUser) WebAuthnIcon() string {
	return ""
}

func (u webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func splitTransport(raw string) []protocol.AuthenticatorTransport {
	if raw == "" {
		return nil
	}
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return []protocol.AuthenticatorTransport{protocol.AuthenticatorTransport(raw)}
	}
	out := make([]protocol.AuthenticatorTransport, len(names))
	for i, name := range names {
		out[i] = protocol.AuthenticatorTransport(name)
	}
	return out
}

func formatTransport(transports []protocol.AuthenticatorTransport) string {
	if len(transports) == 0 {
		return ""
	}
	names := make([]string, len(transports))
	for i, t := range transports {
		names[i] = string(t)
	}
	b, _ := json.Marshal(names)
	return string(b)
}
