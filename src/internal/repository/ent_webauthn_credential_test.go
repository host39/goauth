package repository_test

import (
	"context"
	"testing"
	"time"

	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/tests/support"
	"github.com/google/uuid"
)

func TestWebAuthnMultipleCredentialsPerUser(t *testing.T) {
	client, err := support.OpenForTest(context.Background())
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	users := repository.NewEntUserRepository(client.Ent)
	webauthnCreds := repository.NewEntWebAuthnCredentialRepository(client.Ent)

	userCreds, err := token.PrepareUserCredentials("password123")
	if err != nil {
		t.Fatalf("prepare credentials: %v", err)
	}
	user, err := users.Create(ctx, repository.User{
		ID:           uuid.NewString(),
		Username:     "passkeyuser",
		PasswordHash: userCreds.PasswordHash,
		SRPSalt:      userCreds.SRPSalt,
		SRPVerifier:  userCreds.SRPVerifier,
		Role:         repository.RoleUser,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	now := time.Now().UTC()
	for i, name := range []string{"Primary key", "Backup key"} {
		_, err := webauthnCreds.Create(ctx, repository.WebAuthnCredential{
			ID:              uuid.NewString(),
			UserID:          user.ID,
			CredentialID:    []byte{byte(i), byte(i + 1), byte(i + 2)},
			PublicKey:       []byte("public-key-" + name),
			AttestationType: "none",
			Transport:       `["usb"]`,
			SignCount:       uint32(i),
			BackupEligible:  i == 0,
			BackupState:     i == 1,
			Name:            name,
			AAGUID:          []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
			CreatedAt:       now,
		})
		if err != nil {
			t.Fatalf("create credential %q: %v", name, err)
		}
	}

	count, err := webauthnCreds.CountByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 credentials, got %d", count)
	}

	listed, err := webauthnCreds.ListByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 listed credentials, got %d", len(listed))
	}
	if !listed[0].BackupEligible {
		t.Fatal("expected first credential BackupEligible=true")
	}
	if !listed[1].BackupState {
		t.Fatal("expected second credential BackupState=true")
	}

	if err := webauthnCreds.UpdateAuthenticatorState(ctx, listed[0].ID, 9, true); err != nil {
		t.Fatalf("update authenticator state: %v", err)
	}
	updated, err := webauthnCreds.GetByID(ctx, listed[0].ID)
	if err != nil {
		t.Fatalf("get updated credential: %v", err)
	}
	if updated.SignCount != 9 {
		t.Fatalf("expected sign count 9, got %d", updated.SignCount)
	}
	if !updated.BackupState {
		t.Fatal("expected BackupState=true after update")
	}
}
