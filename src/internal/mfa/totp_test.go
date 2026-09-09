package mfa_test

import (
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/internal/mfa"
	"github.com/pquerna/otp/totp"
)

func TestTOTPProvisioningURI(t *testing.T) {
	secret, uri, err := mfa.GenerateTOTPSecret("alice")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	rebuilt, err := mfa.TOTPProvisioningURI("alice", secret)
	if err != nil {
		t.Fatalf("TOTPProvisioningURI: %v", err)
	}
	if rebuilt != uri {
		t.Fatalf("rebuilt uri %q != original %q", rebuilt, uri)
	}
}

func TestValidateTOTPSkew(t *testing.T) {
	secret, _, err := mfa.GenerateTOTPSecret("alice")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}

	now := time.Now().UTC()

	t.Run("skew 0 accepts current step only", func(t *testing.T) {
		code, err := totp.GenerateCode(secret, now)
		if err != nil {
			t.Fatalf("GenerateCode: %v", err)
		}
		ok, _, err := mfa.ValidateTOTP(secret, code, 0)
		if err != nil {
			t.Fatalf("ValidateTOTP: %v", err)
		}
		if !ok {
			t.Fatal("expected current-step code to be valid at skew 0")
		}

		prevCode, err := totp.GenerateCode(secret, now.Add(-30*time.Second))
		if err != nil {
			t.Fatalf("GenerateCode: %v", err)
		}
		ok, _, err = mfa.ValidateTOTP(secret, prevCode, 0)
		if err != nil {
			t.Fatalf("ValidateTOTP: %v", err)
		}
		if ok {
			t.Fatal("expected previous-step code to be rejected at skew 0")
		}
	})

	t.Run("skew 1 accepts ±30s", func(t *testing.T) {
		for _, offset := range []time.Duration{-30 * time.Second, 30 * time.Second} {
			code, err := totp.GenerateCode(secret, now.Add(offset))
			if err != nil {
				t.Fatalf("GenerateCode(%v): %v", offset, err)
			}
			ok, _, err := mfa.ValidateTOTP(secret, code, 1)
			if err != nil {
				t.Fatalf("ValidateTOTP: %v", err)
			}
			if !ok {
				t.Fatalf("expected code at offset %v to be valid at skew 1", offset)
			}
		}

		code, err := totp.GenerateCode(secret, now.Add(-60*time.Second))
		if err != nil {
			t.Fatalf("GenerateCode: %v", err)
		}
		ok, _, err := mfa.ValidateTOTP(secret, code, 1)
		if err != nil {
			t.Fatalf("ValidateTOTP: %v", err)
		}
		if ok {
			t.Fatal("expected code at -60s to be rejected at skew 1")
		}
	})

	t.Run("skew 4 accepts ±120s but rejects ±150s", func(t *testing.T) {
		for _, offset := range []time.Duration{-120 * time.Second, 120 * time.Second} {
			code, err := totp.GenerateCode(secret, now.Add(offset))
			if err != nil {
				t.Fatalf("GenerateCode(%v): %v", offset, err)
			}
			ok, _, err := mfa.ValidateTOTP(secret, code, 4)
			if err != nil {
				t.Fatalf("ValidateTOTP: %v", err)
			}
			if !ok {
				t.Fatalf("expected code at offset %v to be valid at skew 4", offset)
			}
		}

		for _, offset := range []time.Duration{-150 * time.Second, 150 * time.Second} {
			code, err := totp.GenerateCode(secret, now.Add(offset))
			if err != nil {
				t.Fatalf("GenerateCode(%v): %v", offset, err)
			}
			ok, _, err := mfa.ValidateTOTP(secret, code, 4)
			if err != nil {
				t.Fatalf("ValidateTOTP: %v", err)
			}
			if ok {
				t.Fatalf("expected code at offset %v to be rejected at skew 4", offset)
			}
		}
	})
}
