package token

import (
	"errors"
	"strings"
)

// Authentication assurance levels (acr).
const (
	ACRAAL1 = "aal1"
	ACRAAL2 = "aal2"
)

// Authentication method references (amr).
const (
	AMRPwd      = "pwd"
	AMROTP      = "otp"
	AMRHWK      = "hwk"
	AMRRecovery = "rcc"
)

// AuthContext describes how the session was authenticated for JWT claims.
type AuthContext struct {
	AMR []string
	ACR string
}

// PasswordOnlyAuth returns auth context for password-only login.
func PasswordOnlyAuth() AuthContext {
	return AuthContext{AMR: []string{AMRPwd}, ACR: ACRAAL1}
}

// TOTPAuth returns auth context after TOTP verification.
func TOTPAuth() AuthContext {
	return AuthContext{AMR: []string{AMRPwd, AMROTP}, ACR: ACRAAL2}
}

// RecoveryCodeAuth returns auth context after MFA recovery-code verification.
func RecoveryCodeAuth() AuthContext {
	return AuthContext{AMR: []string{AMRPwd, AMRRecovery}, ACR: ACRAAL2}
}

// WebAuthnAuth returns auth context after WebAuthn verification.
func WebAuthnAuth() AuthContext {
	return AuthContext{AMR: []string{AMRPwd, AMRHWK}, ACR: ACRAAL2}
}

// ValidACR reports whether acr is a known assurance level.
func ValidACR(acr string) bool {
	return acr == ACRAAL1 || acr == ACRAAL2
}

// ValidAMR reports whether amr is a known method reference.
func ValidAMR(amr string) bool {
	switch amr {
	case AMRPwd, AMROTP, AMRHWK, AMRRecovery:
		return true
	default:
		return false
	}
}

// Validate reports whether auth has non-empty, allow-listed ACR and AMR values.
func (a AuthContext) Validate() error {
	if !ValidACR(a.ACR) {
		return errors.New("invalid acr")
	}
	if len(a.AMR) == 0 {
		return errors.New("invalid amr")
	}
	for _, m := range a.AMR {
		if !ValidAMR(m) {
			return errors.New("invalid amr")
		}
	}
	return nil
}

// ParseAMRFromStorage decodes a comma-separated auth_amr column value.
// Empty input yields an empty slice; callers must Validate before issuing tokens.
func ParseAMRFromStorage(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := make([]string, 0, 2)
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || raw[i] == ',' {
			if i > start {
				parts = append(parts, raw[start:i])
			}
			start = i + 1
		}
	}
	return parts
}

// FormatAMRForStorage encodes amr for refresh token storage.
func FormatAMRForStorage(amr []string) string {
	return strings.Join(amr, ",")
}
