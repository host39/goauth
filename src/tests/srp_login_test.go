package auth_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/internal/auth"
	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
)

func TestSRPLoginReplayFinishRejected(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	result := performSRPLogin(t, env.h, "alice", "password123", "")
	if result.code != http.StatusOK {
		t.Fatalf("login finish status=%d body=%s", result.code, result.body)
	}
	code, _ := doJSON(t, env.h, http.MethodPost, auth.APIPath("/login/finish"), map[string]string{
		"challenge_id":  result.challengeID,
		"client_public": result.clientPublic,
		"client_proof":  result.clientProof,
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("replay finish status=%d", code)
	}
}

func TestSRPLoginExpiredChallengeRejected(t *testing.T) {
	env := setupWithConfig(t, config.Config{
		AppEnv:            config.AppEnvLocal,
		CORSAllowOrigins:  []string{"*"},
		MFARequiredRoles:  map[string]struct{}{},
		LoginChallengeTTL: time.Millisecond,
	})
	seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/login/challenge"), nil, nil)
	if code != http.StatusOK {
		t.Fatalf("challenge status=%d body=%s", code, body)
	}
	var challenge struct {
		ChallengeID string `json:"challenge_id"`
	}
	unwrapData(t, body, &challenge)
	time.Sleep(5 * time.Millisecond)
	result := performSRPLogin(t, env.h, "alice", "password123", challenge.ChallengeID)
	if result.code != http.StatusUnauthorized {
		t.Fatalf("expired challenge status=%d", result.code)
	}
}

func TestSRPLoginMFARequiredAfterPasswordProof(t *testing.T) {
	env := setupWithConfig(t, config.Config{
		AppEnv:           config.AppEnvProduction,
		CORSAllowOrigins: []string{"*"},
		MFARequiredRoles: map[string]struct{}{repository.RoleUser: {}},
		MFAEncryptionKey: testMFAKey(),
	})
	seedUser(t, env.users, "mfa-user", "password123", repository.RoleUser)
	status, token, methods := loginMFAChallenge(t, env.h, "mfa-user", "password123")
	if status != "mfa_enrollment_required" || token == "" {
		t.Fatalf("unexpected MFA challenge: status=%s token=%q", status, token)
	}
	if len(methods) == 0 {
		t.Fatalf("expected MFA methods")
	}
}

func TestSRPLoginPasswordChangeRotatesVerifier(t *testing.T) {
	env := setup(t)
	user := seedUser(t, env.users, "alice", "password123", repository.RoleUser)
	login(t, env.h, "alice", "password123")

	pair := login(t, env.h, "alice", "password123")
	newCreds, err := token.PrepareUserCredentials("new-password-1")
	if err != nil {
		t.Fatalf("prepare credentials: %v", err)
	}
	if err := env.users.UpdateCredentials(context.Background(), user.ID, newCreds.PasswordHash, newCreds.SRPSalt, newCreds.SRPVerifier); err != nil {
		t.Fatalf("update credentials: %v", err)
	}

	result := performSRPLogin(t, env.h, "alice", "password123", "")
	if result.code != http.StatusUnauthorized {
		t.Fatalf("old password should fail, status=%d", result.code)
	}
	_ = pair
	login(t, env.h, "alice", "new-password-1")
}
