package auth_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/db/roles"
	"github.com/atb00ker/goauth/src/internal/auth"
	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

func TestPasswordOnlyLoginAMR(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	pair := login(t, env.h, "alice", "password123")
	claims := parseAccessClaims(t, env.tokens, pair.AccessToken)
	if claims.ACR != token.ACRAAL1 || len(claims.AMR) != 1 || claims.AMR[0] != token.AMRPwd {
		t.Fatalf("unexpected amr/acr: %+v", claims)
	}
}

func TestTOTPLoginFlow(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "bob", "password123", repository.RoleUser)
	pair := login(t, env.h, "bob", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("totp begin status=%d body=%s", code, body)
	}
	var begin struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &begin)
	secret := otpSecretFromURI(t, begin.URI)
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{"code": otpCode}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("totp confirm status=%d body=%s", code, body)
	}
	var enrolled token.Pair
	unwrapData(t, body, &enrolled)
	if enrolled.AccessToken == "" || enrolled.RefreshToken == "" {
		t.Fatalf("expected tokens after totp confirm, got %+v", enrolled)
	}
	enrolledClaims := parseAccessClaims(t, env.tokens, enrolled.AccessToken)
	if enrolledClaims.ACR != token.ACRAAL2 {
		t.Fatalf("enroll acr=%s", enrolledClaims.ACR)
	}
	if len(enrolledClaims.AMR) != 2 || enrolledClaims.AMR[0] != token.AMRPwd || enrolledClaims.AMR[1] != token.AMROTP {
		t.Fatalf("enroll amr=%v", enrolledClaims.AMR)
	}

	clearTOTPLastStep(t, env, "bob")
	status, mfaToken, methods := loginMFAChallenge(t, env.h, "bob", "password123")
	if status != "mfa_required" || mfaToken == "" {
		t.Fatalf("unexpected challenge: status=%s token=%q", status, mfaToken)
	}
	if slices.Contains(methods, "recovery") {
		t.Fatalf("expected no recovery in methods before generate: %v", methods)
	}

	otpCode, err = totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/verify"), map[string]string{"totp": otpCode}, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	if code != http.StatusOK {
		t.Fatalf("mfa verify status=%d body=%s", code, body)
	}
	var verified token.Pair
	unwrapData(t, body, &verified)
	claims := parseAccessClaims(t, env.tokens, verified.AccessToken)
	if claims.ACR != token.ACRAAL2 {
		t.Fatalf("acr=%s", claims.ACR)
	}
	if len(claims.AMR) != 2 || claims.AMR[0] != token.AMRPwd || claims.AMR[1] != token.AMROTP {
		t.Fatalf("amr=%v", claims.AMR)
	}
}

func TestTOTPBeginIsIdempotent(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "henry", "password123", repository.RoleUser)
	pair := login(t, env.h, "henry", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("first begin status=%d body=%s", code, body)
	}
	var first struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &first)
	firstSecret := otpSecretFromURI(t, first.URI)

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("second begin status=%d body=%s", code, body)
	}
	var second struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &second)
	secondSecret := otpSecretFromURI(t, second.URI)
	if firstSecret != secondSecret {
		t.Fatalf("expected same secret on duplicate begin, got %q then %q", firstSecret, secondSecret)
	}

	otpCode, err := totp.GenerateCode(firstSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{"code": otpCode}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("totp confirm status=%d body=%s", code, body)
	}
}

func TestRecoveryCodesOptional(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "carol", "password123", repository.RoleUser)
	pair := login(t, env.h, "carol", "password123")
	secret := enrollTOTP(t, env.h, pair)

	clearTOTPLastStep(t, env, "carol")
	_, mfaToken, methods := loginMFAChallenge(t, env.h, "carol", "password123")
	if slices.Contains(methods, "recovery") {
		t.Fatalf("recovery should not be offered before generate: %v", methods)
	}
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/verify"), map[string]string{"totp": otpCode}, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	if code != http.StatusOK {
		t.Fatalf("mfa verify status=%d body=%s", code, body)
	}
	var session token.Pair
	unwrapData(t, body, &session)

	clearTOTPLastStep(t, env, "carol")
	otpCode, err = totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/recovery/generate"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("recovery generate status=%d body=%s", code, body)
	}
	var generated struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	unwrapData(t, body, &generated)
	if len(generated.RecoveryCodes) != 10 {
		t.Fatalf("expected 10 recovery codes, got %d", len(generated.RecoveryCodes))
	}

	_, mfaToken, methods = loginMFAChallenge(t, env.h, "carol", "password123")
	if !slices.Contains(methods, "recovery") {
		t.Fatalf("expected recovery in methods after generate: %v", methods)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/verify"), map[string]string{
		"recovery_code": generated.RecoveryCodes[0],
	}, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	if code != http.StatusOK {
		t.Fatalf("recovery login status=%d body=%s", code, body)
	}
	var recovered token.Pair
	unwrapData(t, body, &recovered)
	claims := parseAccessClaims(t, env.tokens, recovered.AccessToken)
	if claims.ACR != token.ACRAAL2 {
		t.Fatalf("acr=%s", claims.ACR)
	}
	if len(claims.AMR) != 2 || claims.AMR[1] != token.AMRRecovery {
		t.Fatalf("expected amr with rcc, got %v", claims.AMR)
	}
}

func TestWebAuthnDeleteRequiresOwnership(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "owner", "password123", repository.RoleUser)
	other := seedUser(t, env.users, "other", "password123", repository.RoleUser)

	pair := login(t, env.h, "owner", "password123")
	secret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "owner", "password123", secret)

	foreignID := uuid.NewString()
	_, err := env.webauthnCreds.Create(t.Context(), repository.WebAuthnCredential{
		ID:              foreignID,
		UserID:          other.ID,
		CredentialID:    []byte{9, 9, 9},
		PublicKey:       []byte("pk"),
		AttestationType: "none",
		Transport:       "[]",
		Name:            "foreign",
		AAGUID:          []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		CreatedAt:       time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create foreign cred: %v", err)
	}

	clearTOTPLastStep(t, env, "owner")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("otp: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodDelete, auth.APIPath("/mfa/webauthn/credentials/")+foreignID, map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for foreign credential, got %d body=%s", code, body)
	}
}

func TestTOTPBeginRequiresProofWhenMFAEnabled(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "eve", "password123", repository.RoleUser)
	pair := login(t, env.h, "eve", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("first begin status=%d body=%s", code, body)
	}
	var begin struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &begin)
	secret := otpSecretFromURI(t, begin.URI)
	otpCode, _ := totp.GenerateCode(secret, time.Now().UTC())
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{"code": otpCode}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", code, body)
	}

	clearTOTPLastStep(t, env, "eve")
	_, mfaToken, _ := loginMFAChallenge(t, env.h, "eve", "password123")
	otpCode, _ = totp.GenerateCode(secret, time.Now().UTC())
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/verify"), map[string]string{"totp": otpCode}, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	var session token.Pair
	unwrapData(t, body, &session)

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), nil, bearer(session))
	if code != http.StatusBadRequest && code != http.StatusUnauthorized {
		t.Fatalf("expected begin without proof to fail, got %d body=%s", code, body)
	}
}

func TestMFATokenCannotAccessMe(t *testing.T) {
	env := setup(t)
	u := seedUser(t, env.users, "dave", "password123", repository.RoleUser)
	enabled := true
	if err := env.users.UpdateMFAState(t.Context(), u.ID, repository.MFAStatePatch{MFAEnabled: &enabled}); err != nil {
		t.Fatalf("mfa state: %v", err)
	}

	_, mfaToken, _ := loginMFAChallenge(t, env.h, "dave", "password123")
	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d body=%s", code, body)
	}
}

func TestMFAEnrollmentRequiredForRole(t *testing.T) {
	cfg := config.Config{
		AppEnv:           config.AppEnvProduction,
		CORSAllowOrigins: []string{"*"},
		MFARequiredRoles: map[string]struct{}{roles.Administrator: {}},
		MFAEncryptionKey: testMFAKey(),
	}
	env := setupWithConfig(t, cfg)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)

	status, mfaToken, _ := loginMFAChallenge(t, env.h, "admin", "password123")
	if status != "mfa_enrollment_required" {
		t.Fatalf("status=%q", status)
	}
	if mfaToken == "" {
		t.Fatal("expected mfa_token")
	}

	mfaAuth := map[string]string{"Authorization": "Bearer " + mfaToken}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), nil, mfaAuth)
	if code != http.StatusOK {
		t.Fatalf("totp begin status=%d body=%s", code, body)
	}
	var begin struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &begin)
	secret := otpSecretFromURI(t, begin.URI)
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{
		"code": otpCode,
	}, mfaAuth)
	if code != http.StatusOK {
		t.Fatalf("totp confirm status=%d body=%s", code, body)
	}
	var session token.Pair
	unwrapData(t, body, &session)
	if session.AccessToken == "" || session.RefreshToken == "" {
		t.Fatalf("expected tokens after enrollment, got %+v", session)
	}
	claims := parseAccessClaims(t, env.tokens, session.AccessToken)
	if claims.ACR != token.ACRAAL2 {
		t.Fatalf("acr=%s", claims.ACR)
	}
	if len(claims.AMR) != 2 || claims.AMR[0] != token.AMRPwd || claims.AMR[1] != token.AMROTP {
		t.Fatalf("amr=%v", claims.AMR)
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("/me status=%d body=%s", code, body)
	}
}

func parseAccessClaims(t *testing.T, mgr *token.Manager, raw string) *token.Claims {
	t.Helper()
	claims, err := mgr.ParseAccess(raw)
	if err != nil {
		t.Fatalf("parse access: %v", err)
	}
	return claims
}

func otpSecretFromURI(t *testing.T, uri string) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("parse uri: %v", err)
	}
	secret := u.Query().Get("secret")
	if secret == "" {
		if i := strings.Index(uri, "secret="); i >= 0 {
			secret = uri[i+len("secret="):]
			if j := strings.IndexAny(secret, "&"); j >= 0 {
				secret = secret[:j]
			}
		}
	}
	if secret == "" {
		t.Fatalf("no secret in uri %q", uri)
	}
	return secret
}

func loginWithMFA(t *testing.T, env testEnv, username, password, totpSecret string) token.Pair {
	t.Helper()
	clearTOTPLastStep(t, env, username)
	_, mfaToken, _ := loginMFAChallenge(t, env.h, username, password)
	otpCode, err := totp.GenerateCode(totpSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/verify"), map[string]string{
		"totp": otpCode,
	}, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	if code != http.StatusOK {
		t.Fatalf("mfa verify status=%d body=%s", code, body)
	}
	var session token.Pair
	unwrapData(t, body, &session)
	return session
}

func generateRecoveryCodesForUser(t *testing.T, env testEnv, username, password, totpSecret string) []string {
	t.Helper()
	session := loginWithMFA(t, env, username, password, totpSecret)
	clearTOTPLastStep(t, env, username)
	otpCode, err := totp.GenerateCode(totpSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/recovery/generate"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("recovery generate status=%d body=%s", code, body)
	}
	var generated struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	unwrapData(t, body, &generated)
	return generated.RecoveryCodes
}

func fetchMe(t *testing.T, env testEnv, pair token.Pair) struct {
	MFAEnabled           bool     `json:"mfa_enabled"`
	MFAMethods           []string `json:"mfa_methods"`
	RecoveryCodesEnabled bool     `json:"recovery_codes_enabled"`
} {
	t.Helper()
	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("me status=%d body=%s", code, body)
	}
	var me struct {
		MFAEnabled           bool     `json:"mfa_enabled"`
		MFAMethods           []string `json:"mfa_methods"`
		RecoveryCodesEnabled bool     `json:"recovery_codes_enabled"`
	}
	unwrapData(t, body, &me)
	return me
}

func seedPasskeyForUser(t *testing.T, env testEnv, userID, name string) string {
	t.Helper()
	id := uuid.NewString()
	_, err := env.webauthnCreds.Create(t.Context(), repository.WebAuthnCredential{
		ID:              id,
		UserID:          userID,
		CredentialID:    []byte{1, 2, 3},
		PublicKey:       []byte("pk"),
		AttestationType: "none",
		Transport:       "[]",
		Name:            name,
		AAGUID:          []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		CreatedAt:       time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create passkey: %v", err)
	}
	enabled := true
	if err := env.users.UpdateMFAState(t.Context(), userID, repository.MFAStatePatch{MFAEnabled: &enabled}); err != nil {
		t.Fatalf("enable mfa: %v", err)
	}
	return id
}

func TestTOTPDisableClearsRecoveryWhenLastPrimaryFactor(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "grace", "password123", repository.RoleUser)
	pair := login(t, env.h, "grace", "password123")
	secret := enrollTOTP(t, env.h, pair)
	_ = generateRecoveryCodesForUser(t, env, "grace", "password123", secret)

	session := loginWithMFA(t, env, "grace", "password123", secret)
	clearTOTPLastStep(t, env, "grace")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodDelete, auth.APIPath("/mfa/totp"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("totp disable status=%d body=%s", code, body)
	}

	pair = login(t, env.h, "grace", "password123")
	me := fetchMe(t, env, pair)
	if me.MFAEnabled {
		t.Fatal("expected mfa_enabled false after removing last primary factor")
	}
	if me.RecoveryCodesEnabled {
		t.Fatal("expected recovery codes cleared when last primary factor removed")
	}
	if slices.Contains(me.MFAMethods, "recovery") {
		t.Fatalf("expected recovery absent from methods: %v", me.MFAMethods)
	}
}

func loginWithRecovery(t *testing.T, env testEnv, username, password, recoveryCode string) token.Pair {
	t.Helper()
	_, mfaToken, _ := loginMFAChallenge(t, env.h, username, password)
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/verify"), map[string]string{
		"recovery_code": recoveryCode,
	}, map[string]string{
		"Authorization": "Bearer " + mfaToken,
	})
	if code != http.StatusOK {
		t.Fatalf("recovery verify status=%d body=%s", code, body)
	}
	var session token.Pair
	unwrapData(t, body, &session)
	return session
}

func TestTOTPDisableKeepsRecoveryWhenPasskeyRemains(t *testing.T) {
	env := setup(t)
	u := seedUser(t, env.users, "heidi", "password123", repository.RoleUser)
	pair := login(t, env.h, "heidi", "password123")
	secret := enrollTOTP(t, env.h, pair)
	codes := generateRecoveryCodesForUser(t, env, "heidi", "password123", secret)
	seedPasskeyForUser(t, env, u.ID, "laptop")

	session := loginWithMFA(t, env, "heidi", "password123", secret)
	clearTOTPLastStep(t, env, "heidi")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodDelete, auth.APIPath("/mfa/totp"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("totp disable status=%d body=%s", code, body)
	}

	session = loginWithRecovery(t, env, "heidi", "password123", codes[1])
	me := fetchMe(t, env, session)
	if !me.MFAEnabled {
		t.Fatal("expected mfa_enabled true while passkey remains")
	}
	if !me.RecoveryCodesEnabled {
		t.Fatal("expected recovery codes to remain when a passkey is still enrolled")
	}
}

func TestWebAuthnDeleteClearsRecoveryWhenLastPrimaryFactor(t *testing.T) {
	env := setup(t)
	u := seedUser(t, env.users, "ivan", "password123", repository.RoleUser)
	pair := login(t, env.h, "ivan", "password123")
	secret := enrollTOTP(t, env.h, pair)
	codes := generateRecoveryCodesForUser(t, env, "ivan", "password123", secret)
	passkeyID := seedPasskeyForUser(t, env, u.ID, "phone")

	session := loginWithMFA(t, env, "ivan", "password123", secret)
	clearTOTPLastStep(t, env, "ivan")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodDelete, auth.APIPath("/mfa/totp"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("totp disable status=%d body=%s", code, body)
	}

	session = loginWithRecovery(t, env, "ivan", "password123", codes[1])
	code, body = doJSON(t, env.h, http.MethodDelete, auth.APIPath("/mfa/webauthn/credentials/")+passkeyID, map[string]string{
		"recovery_code": codes[2],
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("delete passkey status=%d body=%s", code, body)
	}

	pair = login(t, env.h, "ivan", "password123")
	me := fetchMe(t, env, pair)
	if me.MFAEnabled {
		t.Fatal("expected mfa_enabled false after removing last primary factor")
	}
	if me.RecoveryCodesEnabled {
		t.Fatal("expected recovery codes cleared when last primary factor removed")
	}
}

func TestWebAuthnRegisterBeginRejectsAAL2WithoutProof(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "laura", "password123", repository.RoleUser)
	pair := login(t, env.h, "laura", "password123")
	secret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "laura", "password123", secret)

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/begin"), nil, bearer(session))
	if code != http.StatusUnauthorized {
		t.Fatalf("register begin without proof status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "invalid credentials") {
		t.Fatalf("expected invalid credentials, got body=%s", body)
	}
}

func TestWebAuthnRegisterBeginAcceptsTOTPProofOnAAL2Session(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "laura2", "password123", repository.RoleUser)
	pair := login(t, env.h, "laura2", "password123")
	secret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "laura2", "password123", secret)

	clearTOTPLastStep(t, env, "laura2")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate proof code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/begin"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("register begin status=%d body=%s", code, body)
	}
	var begin struct {
		SessionID string          `json:"session_id"`
		Options   json.RawMessage `json:"options"`
	}
	unwrapData(t, body, &begin)
	if begin.SessionID == "" {
		t.Fatal("expected session_id")
	}
	var optionsEnvelope struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(begin.Options, &optionsEnvelope); err != nil {
		t.Fatalf("unmarshal options: %v", err)
	}
	if optionsEnvelope.PublicKey.Challenge == "" {
		t.Fatalf("expected publicKey.challenge in options, got %s", begin.Options)
	}

	stored, err := env.webauthnSessions.GetByID(t.Context(), begin.SessionID)
	if err != nil {
		t.Fatalf("load ceremony session: %v", err)
	}
	if !strings.Contains(string(stored.SessionData), `"step_up_satisfied":true`) {
		t.Fatalf("expected ceremony step-up flag in session data: %s", stored.SessionData)
	}
}

func TestWebAuthnRegisterBeginRejectsInvalidProof(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "laura3", "password123", repository.RoleUser)
	pair := login(t, env.h, "laura3", "password123")
	secret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "laura3", "password123", secret)

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/begin"), map[string]string{
		"totp": "000000",
	}, bearer(session))
	if code != http.StatusUnauthorized {
		t.Fatalf("register begin with invalid proof status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "invalid credentials") {
		t.Fatalf("expected invalid credentials, got body=%s", body)
	}
}

func TestWebAuthnRegisterCeremonySingleStepUp(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "judy", "password123", repository.RoleUser)
	pair := login(t, env.h, "judy", "password123")
	secret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "judy", "password123", secret)

	clearTOTPLastStep(t, env, "judy")
	otpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate proof code: %v", err)
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/begin"), map[string]string{
		"totp": otpCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("register begin status=%d body=%s", code, body)
	}
	var begin struct {
		SessionID string          `json:"session_id"`
		Options   json.RawMessage `json:"options"`
	}
	unwrapData(t, body, &begin)
	if begin.SessionID == "" {
		t.Fatal("expected session_id")
	}

	stored, err := env.webauthnSessions.GetByID(t.Context(), begin.SessionID)
	if err != nil {
		t.Fatalf("load ceremony session: %v", err)
	}
	if !strings.Contains(string(stored.SessionData), `"step_up_satisfied":true`) {
		t.Fatalf("expected ceremony step-up flag in session data: %s", stored.SessionData)
	}

	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/finish"), map[string]any{
		"session_id": begin.SessionID,
		"response":   json.RawMessage(`{}`),
		"name":       "Laptop",
	}, bearer(session))
	if code == http.StatusUnauthorized && strings.Contains(string(body), "invalid credentials") {
		t.Fatalf("finish should not require a second step-up, got body=%s", body)
	}
	if code == http.StatusOK {
		t.Fatal("expected finish to fail on invalid webauthn response, not succeed")
	}
}

func TestWebAuthnRegisterFinishRequiresStepUpWithoutCeremonyAuth(t *testing.T) {
	env := setup(t)
	u := seedUser(t, env.users, "kyle", "password123", repository.RoleUser)
	pair := login(t, env.h, "kyle", "password123")
	secret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "kyle", "password123", secret)

	sessionInner, err := json.Marshal(map[string]any{
		"challenge": "no-step-up-challenge",
		"user_id":   []byte(u.ID),
	})
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	ceremonySession := []byte(`{"session":` + string(sessionInner) + `}`)
	sessionID := uuid.NewString()
	now := time.Now().UTC()
	if _, err := env.webauthnSessions.Create(t.Context(), repository.WebAuthnSession{
		ID:          sessionID,
		UserID:      u.ID,
		SessionData: ceremonySession,
		ExpiresAt:   now.Add(5 * time.Minute),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create ceremony session: %v", err)
	}

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/finish"), map[string]any{
		"session_id": sessionID,
		"response":   json.RawMessage(`{}`),
		"name":       "Phone",
	}, bearer(session))
	if code != http.StatusUnauthorized && code != http.StatusBadRequest {
		t.Fatalf("finish status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "invalid credentials") {
		t.Fatalf("expected MFA step-up failure, got body=%s", body)
	}
}

func TestWebAuthnBeginRequiresConfigured(t *testing.T) {
	env := setupWithoutWebAuthn(t)
	seedUser(t, env.users, "nora", "password123", repository.RoleUser)
	pair := login(t, env.h, "nora", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/begin"), map[string]string{
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusBadRequest {
		t.Fatalf("register begin status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "webauthn not configured") {
		t.Fatalf("expected webauthn not configured, got body=%s", body)
	}
}

func TestWebAuthnRegisterBeginRequiresPasswordWhenMFAOff(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "nora2", "password123", repository.RoleUser)
	pair := login(t, env.h, "nora2", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/webauthn/register/begin"), nil, bearer(pair))
	if code != http.StatusBadRequest {
		t.Fatalf("register begin without password status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "password required") {
		t.Fatalf("expected password required, got body=%s", body)
	}
}

func TestTOTPBeginRequiresPasswordWhenMFAOff(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "nora3", "password123", repository.RoleUser)
	pair := login(t, env.h, "nora3", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), nil, bearer(pair))
	if code != http.StatusBadRequest {
		t.Fatalf("begin without password status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "password required") {
		t.Fatalf("expected password required, got body=%s", body)
	}
}

func TestTOTPBeginRejectsInvalidProofWhenMFAEnabled(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "lena", "password123", repository.RoleUser)
	pair := login(t, env.h, "lena", "password123")
	enrolledSecret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "lena", "password123", enrolledSecret)

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"totp": "000000",
	}, bearer(session))
	if code != http.StatusUnauthorized {
		t.Fatalf("begin with invalid proof status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "invalid credentials") {
		t.Fatalf("expected invalid credentials, got body=%s", body)
	}
}

func TestTOTPConfirmRejectsEnrolledSecretDuringReplace(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "mike", "password123", repository.RoleUser)
	pair := login(t, env.h, "mike", "password123")
	enrolledSecret := enrollTOTP(t, env.h, pair)
	session := loginWithMFA(t, env, "mike", "password123", enrolledSecret)

	clearTOTPLastStep(t, env, "mike")
	proofCode, err := totp.GenerateCode(enrolledSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate proof code: %v", err)
	}

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/begin"), map[string]string{
		"totp": proofCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("begin with proof status=%d body=%s", code, body)
	}
	var begin struct {
		URI string `json:"uri"`
	}
	unwrapData(t, body, &begin)
	pendingSecret := otpSecretFromURI(t, begin.URI)

	enrolledCode, err := totp.GenerateCode(enrolledSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate enrolled code: %v", err)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{
		"code": enrolledCode,
	}, bearer(session))
	if code != http.StatusUnauthorized {
		t.Fatalf("confirm with enrolled secret status=%d body=%s", code, body)
	}
	if !strings.Contains(string(body), "code from previous authenticator") {
		t.Fatalf("expected code from previous authenticator, got body=%s", body)
	}

	pendingCode, err := totp.GenerateCode(pendingSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate pending code: %v", err)
	}
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/mfa/totp/confirm"), map[string]string{
		"code": pendingCode,
	}, bearer(session))
	if code != http.StatusOK {
		t.Fatalf("confirm with pending secret status=%d body=%s", code, body)
	}
	var replaced token.Pair
	unwrapData(t, body, &replaced)
	if replaced.AccessToken == "" || replaced.RefreshToken == "" {
		t.Fatalf("expected tokens after totp replace, got %+v", replaced)
	}
	claims := parseAccessClaims(t, env.tokens, replaced.AccessToken)
	if claims.ACR != token.ACRAAL2 {
		t.Fatalf("acr=%s", claims.ACR)
	}
}
