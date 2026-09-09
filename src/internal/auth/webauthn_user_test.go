package auth

import (
	"testing"

	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestNewWebAuthnUserLoadsCredentialFlags(t *testing.T) {
	t.Parallel()

	user := repository.User{ID: "user-1", Username: "alice"}
	creds := []repository.WebAuthnCredential{{
		CredentialID:    []byte{1, 2, 3},
		PublicKey:       []byte("pk"),
		AttestationType: "none",
		Transport:       `["internal"]`,
		SignCount:       2,
		BackupEligible:  true,
		BackupState:     true,
		AAGUID:          []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	}}

	wuser := newWebAuthnUser(user, creds)
	got := wuser.WebAuthnCredentials()
	if len(got) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(got))
	}

	flags := got[0].Flags
	if !flags.BackupEligible {
		t.Fatal("expected BackupEligible=true")
	}
	if !flags.BackupState {
		t.Fatal("expected BackupState=true")
	}
	if got[0].Authenticator.SignCount != 2 {
		t.Fatalf("expected sign count 2, got %d", got[0].Authenticator.SignCount)
	}
}

func TestNewWebAuthnUserDefaultsFlagsToFalse(t *testing.T) {
	t.Parallel()

	user := repository.User{ID: "user-2", Username: "bob"}
	creds := []repository.WebAuthnCredential{{
		CredentialID:    []byte{9},
		PublicKey:       []byte("pk"),
		AttestationType: "none",
	}}

	wuser := newWebAuthnUser(user, creds)
	flags := wuser.WebAuthnCredentials()[0].Flags
	if flags != (webauthn.CredentialFlags{}) {
		t.Fatalf("expected zero flags, got %+v", flags)
	}
}
