package repository

import (
	"context"
	"time"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/webauthnsession"
)

type EntWebAuthnSessionRepository struct {
	client *ent.Client
}

func NewEntWebAuthnSessionRepository(client *ent.Client) *EntWebAuthnSessionRepository {
	return &EntWebAuthnSessionRepository{client: client}
}

func (r *EntWebAuthnSessionRepository) Create(ctx context.Context, session WebAuthnSession) (WebAuthnSession, error) {
	_ = r.DeleteExpired(ctx, time.Now().UTC())
	row, err := r.client.WebAuthnSession.Create().
		SetID(session.ID).
		SetUserID(session.UserID).
		SetSessionData(session.SessionData).
		SetExpiresAt(session.ExpiresAt).
		SetCreatedAt(session.CreatedAt).
		Save(ctx)
	if err != nil {
		return WebAuthnSession{}, mapConstraint(err)
	}
	return webauthnSessionFromEnt(row), nil
}

func (r *EntWebAuthnSessionRepository) GetByID(ctx context.Context, id string) (WebAuthnSession, error) {
	row, err := r.client.WebAuthnSession.Get(ctx, id)
	if err != nil {
		return WebAuthnSession{}, mapNotFound(err)
	}
	return webauthnSessionFromEnt(row), nil
}

func (r *EntWebAuthnSessionRepository) DeleteByID(ctx context.Context, id string) error {
	err := r.client.WebAuthnSession.DeleteOneID(id).Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntWebAuthnSessionRepository) DeleteExpired(ctx context.Context, before time.Time) error {
	_, err := r.client.WebAuthnSession.Delete().
		Where(webauthnsession.ExpiresAtLT(before)).
		Exec(ctx)
	return err
}

func webauthnSessionFromEnt(row *ent.WebAuthnSession) WebAuthnSession {
	return WebAuthnSession{
		ID:          row.ID,
		UserID:      row.UserID,
		SessionData: row.SessionData,
		ExpiresAt:   row.ExpiresAt,
		CreatedAt:   row.CreatedAt,
	}
}
