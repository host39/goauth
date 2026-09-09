package token_test

import (
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/tests/support"
)

func TestIssueAndParseAccess(t *testing.T) {
	dir := t.TempDir()
	priv, pub, err := support.WriteKeyPair(dir)
	if err != nil {
		t.Fatalf("test keys: %v", err)
	}
	m, err := token.NewManager(
		priv,
		pub,
		"iss",
		"aud",
		time.Minute,
		time.Hour,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	raw, exp, err := m.IssueAccess("user-1", "administrator", token.PasswordOnlyAuth())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if exp.Before(time.Now()) {
		t.Fatal("expiry in the past")
	}

	claims, err := m.ParseAccess(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if claims.Subject != "user-1" || claims.Role != "administrator" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.ACR != token.ACRAAL1 || len(claims.AMR) != 1 || claims.AMR[0] != token.AMRPwd {
		t.Fatalf("unexpected amr/acr: amr=%v acr=%s", claims.AMR, claims.ACR)
	}

	mfaRaw, _, err := m.IssueMFAToken("user-1")
	if err != nil {
		t.Fatalf("mfa issue: %v", err)
	}
	if _, err := m.ParseAccess(mfaRaw); err == nil {
		t.Fatal("mfa token should not parse as access token with valid claims")
	}
	mfaClaims, err := m.ParseMFAToken(mfaRaw)
	if err != nil || mfaClaims.Subject != "user-1" || mfaClaims.Purpose != "mfa" {
		t.Fatalf("mfa parse: %v %+v", err, mfaClaims)
	}

	aal2, _, err := m.IssueAccess("user-1", "administrator", token.TOTPAuth())
	if err != nil {
		t.Fatalf("issue aal2: %v", err)
	}
	aal2Claims, err := m.ParseAccess(aal2)
	if err != nil {
		t.Fatalf("parse aal2: %v", err)
	}
	if aal2Claims.ACR != token.ACRAAL2 {
		t.Fatalf("acr=%s", aal2Claims.ACR)
	}

	rcc, _, err := m.IssueAccess("user-1", "administrator", token.RecoveryCodeAuth())
	if err != nil {
		t.Fatalf("issue rcc: %v", err)
	}
	rccClaims, err := m.ParseAccess(rcc)
	if err != nil {
		t.Fatalf("parse rcc: %v", err)
	}
	if len(rccClaims.AMR) != 2 || rccClaims.AMR[1] != token.AMRRecovery {
		t.Fatalf("amr=%v", rccClaims.AMR)
	}

	if _, _, err := m.IssueAccess("user-1", "administrator", token.AuthContext{}); err == nil {
		t.Fatal("expected IssueAccess to reject empty auth context")
	}

	jwks, err := m.JWKS()
	if err != nil || len(jwks) == 0 {
		t.Fatalf("jwks: %v %s", err, jwks)
	}
}

func TestNewManagerMissingKeys(t *testing.T) {
	dir := t.TempDir()
	_, err := token.NewManager(
		dir+"/missing_private.pem",
		dir+"/missing_public.pem",
		"iss",
		"aud",
		time.Minute,
		time.Hour,
		5*time.Minute,
	)
	if err == nil {
		t.Fatal("expected error when key files are missing")
	}
}
