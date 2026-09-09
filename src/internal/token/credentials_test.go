package token_test

import (
	"testing"

	"github.com/atb00ker/goauth/src/internal/srp"
	"github.com/atb00ker/goauth/src/internal/token"
)

func TestPrepareUserCredentials(t *testing.T) {
	creds, err := token.PrepareUserCredentials("password123")
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if creds.PasswordHash == "" || creds.SRPSalt == "" || creds.SRPVerifier == "" {
		t.Fatalf("missing credential fields: %+v", creds)
	}
	if err := srp.VerifySaltFormat(creds.SRPSalt); err != nil {
		t.Fatalf("srp salt: %v", err)
	}
	got, err := srp.DeriveVerifier("password123", creds.SRPSalt)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if got != creds.SRPVerifier {
		t.Fatalf("verifier mismatch")
	}
}
