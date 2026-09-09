package repository

import (
	"context"
	"errors"
	"time"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/refreshtoken"
)

type EntRefreshTokenRepository struct {
	client *ent.Client
}

func NewEntRefreshTokenRepository(client *ent.Client) *EntRefreshTokenRepository {
	return &EntRefreshTokenRepository{client: client}
}

func (r *EntRefreshTokenRepository) Create(ctx context.Context, tok RefreshToken) (RefreshToken, error) {
	if tok.AuthAMR == "" || tok.AuthACR == "" {
		return RefreshToken{}, errors.New("refresh token auth context required")
	}
	row, err := r.client.RefreshToken.Create().
		SetID(tok.ID).
		SetTokenHash(tok.TokenHash).
		SetExpiresAt(tok.ExpiresAt).
		SetCreatedAt(tok.CreatedAt).
		SetUserID(tok.UserID).
		SetAuthAmr(tok.AuthAMR).
		SetAuthAcr(tok.AuthACR).
		Save(ctx)
	if err != nil {
		return RefreshToken{}, mapConstraint(err)
	}
	return refreshFromEnt(row), nil
}

// ConsumeRefresh atomically marks a refresh token as revoked when it is valid and unused.
func (r *EntRefreshTokenRepository) ConsumeRefresh(ctx context.Context, tokenHash string) (RefreshToken, error) {
	now := time.Now().UTC()
	n, err := r.client.RefreshToken.Update().
		Where(
			refreshtoken.TokenHashEQ(tokenHash),
			refreshtoken.RevokedAtIsNil(),
			refreshtoken.ExpiresAtGT(now),
		).
		SetRevokedAt(now).
		Save(ctx)
	if err != nil {
		return RefreshToken{}, err
	}
	if n == 1 {
		row, err := r.client.RefreshToken.Query().
			Where(refreshtoken.TokenHashEQ(tokenHash)).
			Only(ctx)
		if err != nil {
			return RefreshToken{}, mapNotFound(err)
		}
		return refreshFromEnt(row), nil
	}

	row, err := r.client.RefreshToken.Query().
		Where(refreshtoken.TokenHashEQ(tokenHash)).
		Only(ctx)
	if err != nil {
		return RefreshToken{}, mapNotFound(err)
	}
	stored := refreshFromEnt(row)
	if stored.RevokedAt != nil {
		return stored, ErrRefreshReuse
	}
	if now.After(stored.ExpiresAt) {
		_ = r.DeleteByID(ctx, stored.ID)
		return stored, ErrRefreshExpired
	}
	return RefreshToken{}, ErrNotFound
}

func (r *EntRefreshTokenRepository) DeleteByID(ctx context.Context, id string) error {
	err := r.client.RefreshToken.DeleteOneID(id).Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntRefreshTokenRepository) DeleteByHash(ctx context.Context, tokenHash string) error {
	n, err := r.client.RefreshToken.Delete().
		Where(refreshtoken.TokenHashEQ(tokenHash)).
		Exec(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *EntRefreshTokenRepository) DeleteAllForUser(ctx context.Context, userID string) error {
	_, err := r.client.RefreshToken.Delete().
		Where(refreshtoken.UserIDEQ(userID)).
		Exec(ctx)
	return err
}

func refreshFromEnt(row *ent.RefreshToken) RefreshToken {
	return RefreshToken{
		ID:        row.ID,
		UserID:    row.UserID,
		TokenHash: row.TokenHash,
		ExpiresAt: row.ExpiresAt,
		RevokedAt: row.RevokedAt,
		CreatedAt: row.CreatedAt,
		AuthAMR:   row.AuthAmr,
		AuthACR:   row.AuthAcr,
	}
}
