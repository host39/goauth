package repository

import (
	"context"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/webauthncredential"
)

type EntWebAuthnCredentialRepository struct {
	client *ent.Client
}

func NewEntWebAuthnCredentialRepository(client *ent.Client) *EntWebAuthnCredentialRepository {
	return &EntWebAuthnCredentialRepository{client: client}
}

func (r *EntWebAuthnCredentialRepository) Create(ctx context.Context, cred WebAuthnCredential) (WebAuthnCredential, error) {
	row, err := r.client.WebAuthnCredential.Create().
		SetID(cred.ID).
		SetUserID(cred.UserID).
		SetCredentialID(cred.CredentialID).
		SetPublicKey(cred.PublicKey).
		SetAttestationType(cred.AttestationType).
		SetTransport(cred.Transport).
		SetSignCount(cred.SignCount).
		SetBackupEligible(cred.BackupEligible).
		SetBackupState(cred.BackupState).
		SetName(cred.Name).
		SetAaguid(cred.AAGUID).
		SetCreatedAt(cred.CreatedAt).
		Save(ctx)
	if err != nil {
		return WebAuthnCredential{}, mapConstraint(err)
	}
	return webauthnCredFromEnt(row), nil
}

func (r *EntWebAuthnCredentialRepository) ListByUser(ctx context.Context, userID string) ([]WebAuthnCredential, error) {
	rows, err := r.client.WebAuthnCredential.Query().
		Where(webauthncredential.UserIDEQ(userID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]WebAuthnCredential, 0, len(rows))
	for _, row := range rows {
		out = append(out, webauthnCredFromEnt(row))
	}
	return out, nil
}

func (r *EntWebAuthnCredentialRepository) GetByID(ctx context.Context, id string) (WebAuthnCredential, error) {
	row, err := r.client.WebAuthnCredential.Get(ctx, id)
	if err != nil {
		return WebAuthnCredential{}, mapNotFound(err)
	}
	return webauthnCredFromEnt(row), nil
}

func (r *EntWebAuthnCredentialRepository) GetByCredentialID(ctx context.Context, userID string, credentialID []byte) (WebAuthnCredential, error) {
	row, err := r.client.WebAuthnCredential.Query().
		Where(
			webauthncredential.UserIDEQ(userID),
			webauthncredential.CredentialIDEQ(credentialID),
		).
		Only(ctx)
	if err != nil {
		return WebAuthnCredential{}, mapNotFound(err)
	}
	return webauthnCredFromEnt(row), nil
}

func (r *EntWebAuthnCredentialRepository) UpdateAuthenticatorState(ctx context.Context, id string, signCount uint32, backupState bool) error {
	err := r.client.WebAuthnCredential.UpdateOneID(id).
		SetSignCount(signCount).
		SetBackupState(backupState).
		Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntWebAuthnCredentialRepository) Delete(ctx context.Context, id string) error {
	err := r.client.WebAuthnCredential.DeleteOneID(id).Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntWebAuthnCredentialRepository) DeleteAllForUser(ctx context.Context, userID string) error {
	_, err := r.client.WebAuthnCredential.Delete().
		Where(webauthncredential.UserIDEQ(userID)).
		Exec(ctx)
	return err
}

func (r *EntWebAuthnCredentialRepository) CountByUser(ctx context.Context, userID string) (int, error) {
	return r.client.WebAuthnCredential.Query().
		Where(webauthncredential.UserIDEQ(userID)).
		Count(ctx)
}

func webauthnCredFromEnt(row *ent.WebAuthnCredential) WebAuthnCredential {
	return WebAuthnCredential{
		ID:              row.ID,
		UserID:          row.UserID,
		CredentialID:    row.CredentialID,
		PublicKey:       row.PublicKey,
		AttestationType: row.AttestationType,
		Transport:       row.Transport,
		SignCount:       row.SignCount,
		BackupEligible:  row.BackupEligible,
		BackupState:     row.BackupState,
		Name:            row.Name,
		AAGUID:          row.Aaguid,
		CreatedAt:       row.CreatedAt,
	}
}
