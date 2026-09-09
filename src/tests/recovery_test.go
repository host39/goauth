package auth_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/internal/auth"
	"github.com/atb00ker/goauth/src/internal/e2ee"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/pquerna/otp/totp"
)

func enrollTOTP(t *testing.T, h http.Handler, pair token.Pair) (secret string) {
	t.Helper()
	code, body := doJSON(t, h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("totp begin status=%d body=%s", code, body)
	}
	var begin struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &begin)
	secret = otpSecretFromURI(t, begin.URI)
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body = doJSON(t, h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{"code": otpCode}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("totp confirm status=%d body=%s", code, body)
	}
	return secret
}

// clearTOTPLastStep resets replay protection so a new code in the same 30s window can be used.
func clearTOTPLastStep(t *testing.T, env testEnv, username string) {
	t.Helper()
	u, err := env.users.GetByUsername(context.Background(), username)
	if err != nil {
		t.Fatalf("get user %q: %v", username, err)
	}
	if err := env.users.SetTOTPLastStep(context.Background(), u.ID, 0); err != nil {
		t.Fatalf("clear totp last step: %v", err)
	}
}

func setRecoveryEmail(t *testing.T, h http.Handler, pair token.Pair, email, password string) {
	t.Helper()
	code, body := doJSON(t, h, http.MethodPut, auth.APIPath("/recovery/email"), map[string]string{
		"email":    email,
		"password": password,
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("set recovery email status=%d body=%s", code, body)
	}
}

func TestRecoveryEmailEnrollment(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "dana", "password123", repository.RoleUser)
	pair := login(t, env.h, "dana", "password123")
	setRecoveryEmail(t, env.h, pair, "dana@example.com", "password123")

	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("me status=%d body=%s", code, body)
	}
	var me struct {
		RecoveryEmailEnabled bool `json:"recovery_email_enabled"`
	}
	unwrapData(t, body, &me)
	if !me.RecoveryEmailEnabled {
		t.Fatal("expected recovery_email_enabled true")
	}
}

func TestSelfServePasswordResetWithMFA(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "erin", "password123", repository.RoleUser)
	pair := login(t, env.h, "erin", "password123")
	secret := enrollTOTP(t, env.h, pair)
	setRecoveryEmail(t, env.h, pair, "erin@example.com", "password123")

	env.mail.Messages = nil
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/recovery/password/begin"), map[string]string{
		"username": "erin",
		"email":    "erin@example.com",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("begin status=%d body=%s", code, body)
	}
	if len(env.mail.Messages) != 1 {
		t.Fatalf("expected 1 email, got %d", len(env.mail.Messages))
	}
	resetToken := tokenLineFromEmail(env.mail.Messages[0].Body)
	clearTOTPLastStep(t, env, "erin")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/recovery/password/complete"), map[string]string{
		"token":        resetToken,
		"new_password": "newpassword456",
		"totp":         otpCode,
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("complete status=%d body=%s", code, body)
	}

	result := performSRPLogin(t, env.h, "erin", "password123", "")
	if result.code != http.StatusUnauthorized || !strings.Contains(string(result.body), "invalid credentials") {
		t.Fatalf("old password should fail, body=%s", result.body)
	}
	loginWithMFA(t, env, "erin", "newpassword456", secret)
}

func tokenLineFromEmail(body string) string {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "Token:" && i+1 < len(lines) {
			return strings.TrimSpace(lines[i+1])
		}
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, " ") {
			continue
		}
		if strings.HasPrefix(line, "Use ") || strings.HasPrefix(line, "Share ") || strings.HasPrefix(line, "A ") || strings.HasPrefix(line, "Your ") {
			continue
		}
		if strings.Contains(line, "#token=") {
			parts := strings.SplitN(line, "#token=", 2)
			if len(parts) == 2 {
				return parts[1]
			}
		}
		if strings.Contains(line, "?token=") {
			parts := strings.SplitN(line, "?token=", 2)
			if len(parts) == 2 {
				return parts[1]
			}
		}
		return line
	}
	return ""
}

func TestAdvancedRecoverySelfServeWithVaultSlot(t *testing.T) {
	env := setup(t)
	user := seedUser(t, env.users, "frank", "password123", repository.RoleUser)
	pair := login(t, env.h, "frank", "password123")
	setRecoveryEmail(t, env.h, pair, "frank@example.com", "password123")

	initBody := map[string]any{
		"slots": []map[string]any{
			{
				"slot_type": e2ee.SlotTypePassword,
				"salt":      "AQIDBAUGBwgJCgsMDQ4PEA",
				"wrap_blob": "abc.def",
				"password":  "password123",
			},
			{
				"slot_type": e2ee.SlotTypeRecoveryPhrase,
				"salt":      "BQIDBAUGBwgJCgsMDQ4PEB",
				"wrap_blob": "ghi.jkl",
				"password":  "password123",
			},
		},
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/initialize"), initBody, bearer(pair))
	if code != http.StatusCreated {
		t.Fatalf("vault initialize status=%d body=%s", code, body)
	}

	enrollTOTP(t, env.h, pair)

	env.mail.Messages = nil
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/recovery/advanced/begin"), map[string]string{
		"username": "frank",
		"email":    "frank@example.com",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("advanced begin status=%d body=%s", code, body)
	}
	if len(env.mail.Messages) != 1 {
		t.Fatalf("expected advanced recovery email, got %d", len(env.mail.Messages))
	}
	recoveryToken := tokenLineFromEmail(env.mail.Messages[0].Body)
	if recoveryToken == "" {
		t.Fatalf("could not parse token from email: %q", env.mail.Messages[0].Body)
	}

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/recovery/advanced/context"), map[string]string{
		"token": recoveryToken,
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("advanced context status=%d body=%s", code, body)
	}
	var ctxResp struct {
		E2EEVaultInitialized bool `json:"e2ee_vault_initialized"`
		E2EESlots            []struct {
			SlotType string `json:"slot_type"`
		} `json:"e2ee_slots"`
		VaultRecoveryMethods []string `json:"vault_recovery_methods"`
	}
	unwrapData(t, body, &ctxResp)
	if !ctxResp.E2EEVaultInitialized {
		t.Fatal("expected vault initialized in context")
	}
	if len(ctxResp.VaultRecoveryMethods) != 1 || ctxResp.VaultRecoveryMethods[0] != e2ee.SlotTypeRecoveryPhrase {
		t.Fatalf("unexpected vault_recovery_methods: %v", ctxResp.VaultRecoveryMethods)
	}

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/recovery/advanced/complete"), map[string]any{
		"token":        recoveryToken,
		"new_password": "resetpass789",
		"password_slot": map[string]string{
			"salt":      "CQIDBAUGBwgJCgsMDQ4PEC",
			"wrap_blob": "mno.pqr",
		},
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("advanced complete status=%d body=%s", code, body)
	}

	u, err := env.users.GetByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.MFAEnabled || u.HasTOTP() {
		t.Fatalf("expected MFA cleared, mfa_enabled=%v totp=%v", u.MFAEnabled, u.HasTOTP())
	}
	login(t, env.h, "frank", "resetpass789")
}

func TestAdvancedRecoveryBeginBlockedWithoutVaultRecoverySlot(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "gina", "password123", repository.RoleUser)
	pair := login(t, env.h, "gina", "password123")
	setRecoveryEmail(t, env.h, pair, "gina@example.com", "password123")

	initBody := map[string]any{
		"slots": []map[string]any{
			{
				"slot_type": e2ee.SlotTypePassword,
				"salt":      "AQIDBAUGBwgJCgsMDQ4PEA",
				"wrap_blob": "abc.def",
				"password":  "password123",
			},
		},
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/initialize"), initBody, bearer(pair))
	if code != http.StatusCreated {
		t.Fatalf("vault initialize status=%d body=%s", code, body)
	}

	env.mail.Messages = nil
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/recovery/advanced/begin"), map[string]string{
		"username": "gina",
		"email":    "gina@example.com",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("advanced begin status=%d body=%s", code, body)
	}
	if len(env.mail.Messages) != 0 {
		t.Fatalf("expected no email for password-only vault, got %d", len(env.mail.Messages))
	}
}
