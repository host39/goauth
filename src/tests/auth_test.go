package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/internal/auth"
	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/mfa"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/srp"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/tests/support"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

type testEnv struct {
	h                http.Handler
	users            repository.UserRepository
	webauthnCreds    repository.WebAuthnCredentialRepository
	webauthnSessions repository.WebAuthnSessionRepository
	tokens           *token.Manager
	mail             *support.Memory
}

type apiUser struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	CreatedAt  time.Time `json:"created_at"`
	MFAEnabled bool      `json:"mfa_enabled"`
}

type apiUserList struct {
	Items []apiUser `json:"items"`
	Total int       `json:"total"`
}

type registerUserResponse struct {
	apiUser
	AccessToken string `json:"access_token"`
}

func testMFAKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func setupWithOptions(t *testing.T, cfg config.Config, enableWebAuthn bool) testEnv {
	t.Helper()
	dir := t.TempDir()
	client, err := support.OpenForTest(context.Background())
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	priv, pub, err := support.WriteKeyPair(dir)
	if err != nil {
		t.Fatalf("test keys: %v", err)
	}
	tokens, err := token.NewManager(
		priv,
		pub,
		"test-issuer",
		"test-audience",
		15*time.Minute,
		24*time.Hour,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("tokens: %v", err)
	}

	if len(cfg.MFAEncryptionKey) == 0 {
		cfg.MFAEncryptionKey = testMFAKey()
	}
	if cfg.MFAMaxFailures == 0 {
		cfg.MFAMaxFailures = 5
	}
	if cfg.MFALockoutTTL == 0 {
		cfg.MFALockoutTTL = 15 * time.Minute
	}
	if cfg.MFATokenTTL == 0 {
		cfg.MFATokenTTL = 5 * time.Minute
	}
	if cfg.RecoveryPasswordTokenTTL == 0 {
		cfg.RecoveryPasswordTokenTTL = time.Hour
	}
	if cfg.RecoveryAdvancedTokenTTL == 0 {
		cfg.RecoveryAdvancedTokenTTL = 30 * time.Minute
	}
	if cfg.WebAuthnRPDisplayName == "" {
		cfg.WebAuthnRPDisplayName = "GoAuth"
	}
	if cfg.WebAuthnRPID == "" {
		cfg.WebAuthnRPID = "localhost"
	}
	if len(cfg.WebAuthnRPOrigins) == 0 {
		cfg.WebAuthnRPOrigins = []string{"http://localhost:8100"}
	}
	if cfg.CORSAllowOrigins == nil {
		cfg.CORSAllowOrigins = []string{"*"}
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "error"
	}
	if cfg.LoginChallengeTTL == 0 {
		cfg.LoginChallengeTTL = 120 * time.Second
	}

	logger, err := logging.New(cfg)
	if err != nil {
		t.Fatalf("logger: %v", err)
	}

	encryptor, err := mfa.NewEncryptor(cfg.MFAEncryptionKey)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	var webAuthnRP *webauthn.WebAuthn
	if enableWebAuthn {
		webAuthnRP, err = mfa.NewWebAuthn(cfg.WebAuthnRPDisplayName, cfg.WebAuthnRPID, cfg.WebAuthnRPOrigins)
		if err != nil {
			t.Fatalf("webauthn: %v", err)
		}
	}

	users := repository.NewEntUserRepository(client.Ent)
	vaultSlots := repository.NewEntE2EEVaultSlotRepository(client.Ent)
	refresh := repository.NewEntRefreshTokenRepository(client.Ent)
	recovery := repository.NewEntMFARecoveryCodeRepository(client.Ent)
	webauthnCreds := repository.NewEntWebAuthnCredentialRepository(client.Ent)
	webauthnSessions := repository.NewEntWebAuthnSessionRepository(client.Ent)
	challenges := repository.NewEntRecoveryChallengeRepository(client.Ent)
	tx := repository.NewEntTransactor(client.Ent)
	memMail := &support.Memory{}
	return testEnv{
		h:                auth.NewServer(users, vaultSlots, refresh, recovery, webauthnCreds, webauthnSessions, tx, tokens, cfg, logger, encryptor, webAuthnRP, memMail, challenges, auth.SecurityStores{}).Handler(),
		users:            users,
		webauthnCreds:    webauthnCreds,
		webauthnSessions: webauthnSessions,
		tokens:           tokens,
		mail:             memMail,
	}
}

func setupWithConfig(t *testing.T, cfg config.Config) testEnv {
	t.Helper()
	return setupWithOptions(t, cfg, true)
}

func setupWithoutWebAuthn(t *testing.T) testEnv {
	t.Helper()
	cfg := config.Config{
		AppEnv:           config.AppEnvLocal,
		CORSAllowOrigins: []string{"*"},
		MFARequiredRoles: map[string]struct{}{},
	}
	return setupWithOptions(t, cfg, false)
}

func setup(t *testing.T) testEnv {
	t.Helper()
	cfg := config.Config{
		AppEnv:           config.AppEnvLocal,
		CORSAllowOrigins: []string{"*"},
		MFARequiredRoles: map[string]struct{}{},
	}
	return setupWithConfig(t, cfg)
}

func seedUser(t *testing.T, users repository.UserRepository, username, password, role string) repository.User {
	t.Helper()
	creds, err := token.PrepareUserCredentials(password)
	if err != nil {
		t.Fatalf("credentials: %v", err)
	}
	u, err := users.Create(context.Background(), repository.User{
		ID:           uuid.NewString(),
		Username:     username,
		PasswordHash: creds.PasswordHash,
		SRPSalt:      creds.SRPSalt,
		SRPVerifier:  creds.SRPVerifier,
		Role:         role,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return u
}

func login(t *testing.T, h http.Handler, username, password string) token.Pair {
	t.Helper()
	return loginWithChallenge(t, h, username, password, "")
}

func loginWithChallenge(t *testing.T, h http.Handler, username, password, challengeID string) token.Pair {
	t.Helper()
	result := performSRPLogin(t, h, username, password, challengeID)
	if result.code != http.StatusOK {
		t.Fatalf("login finish status=%d body=%s", result.code, result.body)
	}
	var finish struct {
		token.Pair
		ServerProof string `json:"server_proof"`
		Status      string `json:"status"`
		MFAToken    string `json:"mfa_token"`
	}
	unwrapData(t, result.body, &finish)
	if finish.Status == "mfa_required" || finish.Status == "mfa_enrollment_required" {
		t.Fatalf("unexpected MFA challenge during login: %s", finish.Status)
	}
	if finish.ServerProof != "" {
		if err := result.ephemeral.VerifyServerProof(username, password, result.srpSalt, result.serverPublic, result.clientProof, finish.ServerProof); err != nil {
			t.Fatalf("server proof: %v", err)
		}
	}
	return finish.Pair
}

type srpLoginResult struct {
	code         int
	body         []byte
	challengeID  string
	clientPublic string
	clientProof  string
	srpSalt      string
	serverPublic string
	ephemeral    *srp.ClientEphemeral
}

func performSRPLogin(t *testing.T, h http.Handler, username, password, challengeID string) srpLoginResult {
	t.Helper()
	username = repository.NormalizeUsername(username)
	if challengeID == "" {
		code, body := doJSON(t, h, http.MethodGet, auth.APIPath("/login/challenge"), nil, nil)
		if code != http.StatusOK {
			t.Fatalf("challenge status=%d body=%s", code, body)
		}
		var challenge struct {
			ChallengeID string `json:"challenge_id"`
		}
		unwrapData(t, body, &challenge)
		challengeID = challenge.ChallengeID
	}

	clientPublic, ephemeral, err := srp.NewClientEphemeral()
	if err != nil {
		t.Fatalf("client ephemeral: %v", err)
	}

	code, body := doJSON(t, h, http.MethodPost, auth.APIPath("/login/begin"), map[string]string{
		"challenge_id":  challengeID,
		"username":      username,
		"client_public": clientPublic,
	}, nil)
	if code != http.StatusOK {
		return srpLoginResult{
			code:        code,
			body:        body,
			challengeID: challengeID,
		}
	}
	var begin struct {
		SRPSalt      string `json:"srp_salt"`
		ServerPublic string `json:"server_public"`
	}
	unwrapData(t, body, &begin)

	proof, err := ephemeral.ClientProof(username, password, begin.SRPSalt, begin.ServerPublic)
	if err != nil {
		t.Fatalf("client proof: %v", err)
	}

	code, body = doJSON(t, h, http.MethodPost, auth.APIPath("/login/finish"), map[string]string{
		"challenge_id":  challengeID,
		"client_public": clientPublic,
		"client_proof":  proof,
	}, nil)
	return srpLoginResult{
		code:         code,
		body:         body,
		challengeID:  challengeID,
		clientPublic: clientPublic,
		clientProof:  proof,
		srpSalt:      begin.SRPSalt,
		serverPublic: begin.ServerPublic,
		ephemeral:    ephemeral,
	}
}

func loginMFAChallenge(t *testing.T, h http.Handler, username, password string) (status, mfaToken string, methods []string) {
	t.Helper()
	result := performSRPLogin(t, h, username, password, "")
	if result.code != http.StatusOK {
		t.Fatalf("login finish status=%d body=%s", result.code, result.body)
	}
	var challenge struct {
		Status   string   `json:"status"`
		MFAToken string   `json:"mfa_token"`
		Methods  []string `json:"methods"`
	}
	unwrapData(t, result.body, &challenge)
	return challenge.Status, challenge.MFAToken, challenge.Methods
}

func unwrapData(t *testing.T, body []byte, dest any) {
	t.Helper()
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []any           `json:"errors"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unwrap envelope: %v body=%s", err, body)
	}
	if len(env.Errors) != 0 {
		t.Fatalf("expected empty errors, got %#v", env.Errors)
	}
	if dest == nil {
		if len(env.Data) > 0 && string(env.Data) != "null" {
			t.Fatalf("expected null data, got %s", env.Data)
		}
		return
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		t.Fatalf("expected data payload, got %s", env.Data)
	}
	if err := json.Unmarshal(env.Data, dest); err != nil {
		t.Fatalf("unwrap data: %v data=%s", err, env.Data)
	}
}

func bearer(pair token.Pair) map[string]string {
	return map[string]string{"Authorization": "Bearer " + pair.AccessToken}
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any, headers map[string]string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func TestHealthAndJWKS(t *testing.T) {
	env := setup(t)

	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/health"), nil, nil)
	if code != http.StatusOK {
		t.Fatalf("health status=%d body=%s", code, body)
	}
	req := httptest.NewRequest(http.MethodGet, auth.APIPath("/health"), nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing frame options header")
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/.well-known/jwks.json"), nil, nil)
	if code != http.StatusOK {
		t.Fatalf("jwks status=%d body=%s", code, body)
	}
	var jwks map[string]any
	if err := json.Unmarshal(body, &jwks); err != nil {
		t.Fatalf("jwks json: %v", err)
	}
	keys, ok := jwks["keys"].([]any)
	if !ok || len(keys) != 1 {
		t.Fatalf("expected one jwk, got %#v", jwks["keys"])
	}
}

func TestLoginMeRefreshLogout(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)

	pair := login(t, env.h, "Alice", "password123")

	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("me status=%d body=%s", code, body)
	}
	var me struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	unwrapData(t, body, &me)
	if me.Username != "alice" || me.ID == "" || me.Role != repository.RoleUser {
		t.Fatalf("unexpected me: %#v", me)
	}

	oldRefresh := pair.RefreshToken
	code, body = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": oldRefresh,
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", code, body)
	}
	var refreshed token.Pair
	unwrapData(t, body, &refreshed)
	if refreshed.RefreshToken == "" || refreshed.RefreshToken == oldRefresh {
		t.Fatalf("expected rotated refresh token")
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": oldRefresh,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("reused refresh status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/logout"), map[string]string{
		"refresh_token": refreshed.RefreshToken,
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("logout status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": refreshed.RefreshToken,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("refresh after logout status=%d", code)
	}
}

func TestRegisterRequiresAdmin(t *testing.T) {
	env := setup(t)
	creds := map[string]string{
		"username": "alice",
		"password": "password123",
	}

	code, _ := doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), creds, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated register status=%d", code)
	}

	seedUser(t, env.users, "regular", "password123", repository.RoleUser)
	pair := login(t, env.h, "regular", "password123")
	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), creds, bearer(pair))
	if code != http.StatusForbidden {
		t.Fatalf("user register status=%d", code)
	}

	seedUser(t, env.users, "mgr", "password123", repository.RoleManager)
	mgrPair := login(t, env.h, "mgr", "password123")
	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), creds, bearer(mgrPair))
	if code != http.StatusForbidden {
		t.Fatalf("manager register status=%d", code)
	}
}

func TestAdminRegisterListPatchDelete(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	adminPair := login(t, env.h, "admin", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "alice",
		"password": "password123",
		"role":     repository.RoleManager,
	}, bearer(adminPair))
	if code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", code, body)
	}
	var created registerUserResponse
	unwrapData(t, body, &created)
	if created.Username != "alice" || created.Role != repository.RoleManager {
		t.Fatalf("unexpected created user: %#v", created)
	}
	if created.AccessToken != "" {
		t.Fatal("register must not return tokens")
	}
	aliceID := created.ID

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "alice",
		"password": "password123",
	}, bearer(adminPair))
	if code != http.StatusConflict {
		t.Fatalf("duplicate register status=%d", code)
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users"), nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", code, body)
	}
	var listed apiUserList
	unwrapData(t, body, &listed)
	if len(listed.Items) < 2 {
		t.Fatalf("expected at least 2 users, got %d", len(listed.Items))
	}
	if listed.Total < 2 {
		t.Fatalf("unexpected list envelope: %#v", listed)
	}

	code, body = doJSON(t, env.h, http.MethodPatch, auth.APIPath("/users/")+aliceID, map[string]string{
		"role": repository.RoleUser,
	}, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", code, body)
	}
	var patched apiUser
	unwrapData(t, body, &patched)
	if patched.Role != repository.RoleUser {
		t.Fatalf("expected role user, got %#v", patched)
	}

	code, _ = doJSON(t, env.h, http.MethodDelete, auth.APIPath("/users/")+aliceID, nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("delete status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodDelete, auth.APIPath("/users/")+aliceID, nil, bearer(adminPair))
	if code != http.StatusNotFound {
		t.Fatalf("delete missing status=%d", code)
	}
}

func TestManagerCanListButNotWrite(t *testing.T) {
	env := setup(t)
	admin := seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	seedUser(t, env.users, "mgr", "password123", repository.RoleManager)
	mgrPair := login(t, env.h, "mgr", "password123")

	code, _ := doJSON(t, env.h, http.MethodGet, auth.APIPath("/users"), nil, bearer(mgrPair))
	if code != http.StatusOK {
		t.Fatalf("manager list status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "bob",
		"password": "password123",
	}, bearer(mgrPair))
	if code != http.StatusForbidden {
		t.Fatalf("manager register status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPatch, auth.APIPath("/users/")+admin.ID, map[string]string{
		"role": repository.RoleUser,
	}, bearer(mgrPair))
	if code != http.StatusForbidden {
		t.Fatalf("manager patch status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodDelete, auth.APIPath("/users/")+admin.ID, nil, bearer(mgrPair))
	if code != http.StatusForbidden {
		t.Fatalf("manager delete status=%d", code)
	}
}

func TestUserCannotList(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	pair := login(t, env.h, "alice", "password123")
	code, _ := doJSON(t, env.h, http.MethodGet, auth.APIPath("/users"), nil, bearer(pair))
	if code != http.StatusForbidden {
		t.Fatalf("user list status=%d", code)
	}
}

func TestListUsersPaginationAndMFAFilter(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	adminPair := login(t, env.h, "admin", "password123")

	mfaUser := seedUser(t, env.users, "mfa-user", "password123", repository.RoleUser)
	enabled := true
	if err := env.users.UpdateMFAState(context.Background(), mfaUser.ID, repository.MFAStatePatch{
		MFAEnabled: &enabled,
	}); err != nil {
		t.Fatalf("enable mfa: %v", err)
	}
	seedUser(t, env.users, "plain-user", "password123", repository.RoleUser)

	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?pagination.limit=1&pagination.offset=1"), nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("paginated list status=%d body=%s", code, body)
	}
	var page apiUserList
	unwrapData(t, body, &page)
	if page.Total < 3 || len(page.Items) != 1 {
		t.Fatalf("unexpected paginated list: %#v", page)
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?filters.mfa_enabled=true"), nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("mfa filter status=%d body=%s", code, body)
	}
	unwrapData(t, body, &page)
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("expected 1 MFA-enabled user, got %#v", page)
	}
	if page.Items[0].Username != "mfa-user" {
		t.Fatalf("unexpected MFA user: %#v", page.Items[0])
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?filters.mfa_enabled=false"), nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("mfa disabled filter status=%d body=%s", code, body)
	}
	unwrapData(t, body, &page)
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("expected 2 MFA-disabled users, got %#v", page)
	}

	code, _ = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?filters.mfa_enabled=maybe"), nil, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("invalid mfa_enabled status=%d", code)
	}

	seedUser(t, env.users, "mgr-user", "password123", repository.RoleManager)

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?search=adm"), nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("username filter status=%d body=%s", code, body)
	}
	unwrapData(t, body, &page)
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("expected 1 user matching adm, got %#v", page)
	}
	if page.Items[0].Username != "admin" {
		t.Fatalf("unexpected username match: %#v", page.Items[0])
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?filters.role=manager"), nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("role filter status=%d body=%s", code, body)
	}
	unwrapData(t, body, &page)
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("expected 1 manager, got %#v", page)
	}
	if page.Items[0].Username != "mgr-user" {
		t.Fatalf("unexpected manager user: %#v", page.Items[0])
	}

	code, _ = doJSON(t, env.h, http.MethodGet, auth.APIPath("/users?filters.role=invalid"), nil, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("invalid role status=%d", code)
	}
}

func TestCannotDeleteOrDemoteLastAdmin(t *testing.T) {
	env := setup(t)
	admin := seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	adminPair := login(t, env.h, "admin", "password123")

	code, _ := doJSON(t, env.h, http.MethodDelete, auth.APIPath("/users/")+admin.ID, nil, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("self-delete status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPatch, auth.APIPath("/users/")+admin.ID, map[string]string{
		"role": repository.RoleUser,
	}, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("self role change status=%d", code)
	}

	other := seedUser(t, env.users, "admin_two", "password123", repository.RoleAdministrator)
	code, _ = doJSON(t, env.h, http.MethodPatch, auth.APIPath("/users/")+other.ID, map[string]string{
		"role": repository.RoleManager,
	}, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("demote second admin status=%d", code)
	}
	code, _ = doJSON(t, env.h, http.MethodDelete, auth.APIPath("/users/")+other.ID, nil, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("delete former admin status=%d", code)
	}
}

func TestBadPassword(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "bob", "password123", repository.RoleUser)

	result := performSRPLogin(t, env.h, "bob", "wrong-password", "")
	if result.code != http.StatusUnauthorized {
		t.Fatalf("bad login status=%d", result.code)
	}
}

func TestRegisterValidation(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	adminPair := login(t, env.h, "admin", "password123")

	code, _ := doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "valid_user",
		"password": "short",
	}, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("short password status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "ab",
		"password": "password123",
	}, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("short username status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "bad-user",
		"password": "password123",
	}, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("invalid username status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "role_user",
		"password": "password123",
		"role":     "superadmin",
	}, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("invalid role status=%d", code)
	}
}

func TestRegisterCaseInsensitiveLogin(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	adminPair := login(t, env.h, "admin", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "NewUser",
		"password": "password123",
	}, bearer(adminPair))
	if code != http.StatusCreated {
		t.Fatalf("register username status=%d body=%s", code, body)
	}

	pair := login(t, env.h, "newuser", "password123")
	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("me status=%d body=%s", code, body)
	}
	var me struct {
		Username string `json:"username"`
	}
	unwrapData(t, body, &me)
	if me.Username != "newuser" {
		t.Fatalf("expected newuser, got %#v", me)
	}
}

func TestLoginUnknownUser(t *testing.T) {
	env := setup(t)
	result := performSRPLogin(t, env.h, "nobody", "password123", "")
	if result.code != http.StatusUnauthorized {
		t.Fatalf("unknown user status=%d", result.code)
	}
}

func TestPatchMeUsernameChange(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	pair := login(t, env.h, "alice", "password123")

	code, body := doJSON(t, env.h, http.MethodPatch, auth.APIPath("/me"), map[string]string{
		"username": "alice_new",
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("patch me status=%d body=%s", code, body)
	}
	var newPair token.Pair
	unwrapData(t, body, &newPair)
	if newPair.AccessToken == "" || newPair.RefreshToken == "" {
		t.Fatalf("expected token pair, got %#v", newPair)
	}

	code, body = doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(newPair))
	if code != http.StatusOK {
		t.Fatalf("me after change status=%d body=%s", code, body)
	}
	var me struct {
		Username string `json:"username"`
	}
	unwrapData(t, body, &me)
	if me.Username != "alice_new" {
		t.Fatalf("unexpected username: %#v", me)
	}

	login(t, env.h, "alice_new", "password123")
}

func TestAdminPatchUserUsername(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	alice := seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	adminPair := login(t, env.h, "admin", "password123")

	code, body := doJSON(t, env.h, http.MethodPatch, auth.APIPath("/users/")+alice.ID, map[string]string{
		"username": "alice_updated",
	}, bearer(adminPair))
	if code != http.StatusOK {
		t.Fatalf("admin patch username status=%d body=%s", code, body)
	}
	var patched apiUser
	unwrapData(t, body, &patched)
	if patched.Username != "alice_updated" {
		t.Fatalf("unexpected username: %#v", patched)
	}

	login(t, env.h, "alice_updated", "password123")
}

func TestInvalidJSON(t *testing.T) {
	env := setup(t)
	req := httptest.NewRequest(http.MethodPost, auth.APIPath("/login/begin"), bytes.NewBufferString("{"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid json status=%d", rec.Code)
	}
}

func TestMeUnauthorized(t *testing.T) {
	env := setup(t)

	code, _ := doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("missing auth status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, map[string]string{
		"Authorization": "Bearer not-a-jwt",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("bad bearer status=%d", code)
	}
}

func TestRefreshValidation(t *testing.T) {
	env := setup(t)

	code, _ := doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": "",
	}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("empty refresh status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": "unknown-token",
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unknown refresh status=%d", code)
	}
}

func TestLogoutUnknownRefreshIdempotent(t *testing.T) {
	env := setup(t)
	code, _ := doJSON(t, env.h, http.MethodPost, auth.APIPath("/logout"), map[string]string{
		"refresh_token": "does-not-exist",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("logout unknown status=%d", code)
	}
}

func TestRefreshReuseRevokesAllSessions(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)

	pairA := login(t, env.h, "alice", "password123")
	pairB := login(t, env.h, "alice", "password123")

	oldRefresh := pairA.RefreshToken
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": oldRefresh,
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", code, body)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": oldRefresh,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("reused refresh status=%d", code)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": pairB.RefreshToken,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("other session refresh status=%d", code)
	}
}

func TestChangePasswordRevokesOldRefresh(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	pair := login(t, env.h, "alice", "password123")

	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/password"), map[string]string{
		"current_password": "password123",
		"new_password":     "newpassword456",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("change password status=%d body=%s", code, body)
	}
	var newPair token.Pair
	unwrapData(t, body, &newPair)

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": pair.RefreshToken,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("old refresh after password change status=%d", code)
	}

	login(t, env.h, "alice", "newpassword456")
}

func TestPatchMeRevokesOldRefresh(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	pair := login(t, env.h, "alice", "password123")

	code, body := doJSON(t, env.h, http.MethodPatch, auth.APIPath("/me"), map[string]string{
		"username": "alice_new",
		"password": "password123",
	}, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("patch me status=%d body=%s", code, body)
	}

	code, _ = doJSON(t, env.h, http.MethodPost, auth.APIPath("/refresh"), map[string]string{
		"refresh_token": pair.RefreshToken,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("old refresh after username change status=%d", code)
	}
}

func TestRegisterRejectsLongPassword(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "admin", "password123", repository.RoleAdministrator)
	adminPair := login(t, env.h, "admin", "password123")

	code, _ := doJSON(t, env.h, http.MethodPost, auth.APIPath("/register"), map[string]string{
		"username": "long_user",
		"password": strings.Repeat("a", 129),
	}, bearer(adminPair))
	if code != http.StatusBadRequest {
		t.Fatalf("long password status=%d", code)
	}
}

func TestCORSDefaultDeniesWildcard(t *testing.T) {
	dir := t.TempDir()
	client, err := support.OpenForTest(context.Background())
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	priv, pub, err := support.WriteKeyPair(dir)
	if err != nil {
		t.Fatalf("test keys: %v", err)
	}
	tokens, err := token.NewManager(priv, pub, "test-issuer", "test-audience", 15*time.Minute, 24*time.Hour, 5*time.Minute)
	if err != nil {
		t.Fatalf("tokens: %v", err)
	}

	cfg := config.Config{LogLevel: "error"}
	logger, err := logging.New(cfg)
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	users := repository.NewEntUserRepository(client.Ent)
	vaultSlots := repository.NewEntE2EEVaultSlotRepository(client.Ent)
	refresh := repository.NewEntRefreshTokenRepository(client.Ent)
	tx := repository.NewEntTransactor(client.Ent)
	h := auth.NewServer(users, vaultSlots, refresh, repository.NewEntMFARecoveryCodeRepository(client.Ent), repository.NewEntWebAuthnCredentialRepository(client.Ent), repository.NewEntWebAuthnSessionRepository(client.Ent), tx, tokens, cfg, logger, nil, nil, nil, repository.NewEntRecoveryChallengeRepository(client.Ent), auth.SecurityStores{}).Handler()

	req := httptest.NewRequest(http.MethodGet, auth.APIPath("/health"), nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected no CORS header, got %q", got)
	}
}

func TestRequestBodyTooLarge(t *testing.T) {
	env := setup(t)
	body := strings.Repeat("a", 70<<10)
	req := httptest.NewRequest(http.MethodPost, auth.APIPath("/login/finish"), bytes.NewBufferString(`{"challenge_id":"x","client_public":"y","client_proof":"`+body+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("large body status=%d", rec.Code)
	}
}
