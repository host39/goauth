package repository

import (
	"context"
	"time"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/recoverychallenge"
)

type EntRecoveryChallengeRepository struct {
	client *ent.Client
}

func NewEntRecoveryChallengeRepository(client *ent.Client) *EntRecoveryChallengeRepository {
	return &EntRecoveryChallengeRepository{client: client}
}

func (r *EntRecoveryChallengeRepository) Create(ctx context.Context, c RecoveryChallenge) (RecoveryChallenge, error) {
	row, err := r.client.RecoveryChallenge.Create().
		SetID(c.ID).
		SetUserID(c.UserID).
		SetKind(recoverychallenge.Kind(c.Kind)).
		SetSecretHash(c.SecretHash).
		SetExpiresAt(c.ExpiresAt).
		SetNillableUsedAt(c.UsedAt).
		SetCreatedAt(c.CreatedAt).
		Save(ctx)
	if err != nil {
		return RecoveryChallenge{}, err
	}
	return recoveryChallengeFromEnt(row), nil
}

func (r *EntRecoveryChallengeRepository) FindActiveByKindAndSecretHash(ctx context.Context, kind, secretHash string) (RecoveryChallenge, error) {
	now := time.Now().UTC()
	row, err := r.client.RecoveryChallenge.Query().
		Where(
			recoverychallenge.KindEQ(recoverychallenge.Kind(kind)),
			recoverychallenge.SecretHashEQ(secretHash),
			recoverychallenge.UsedAtIsNil(),
			recoverychallenge.ExpiresAtGT(now),
		).
		Only(ctx)
	if err != nil {
		return RecoveryChallenge{}, mapNotFound(err)
	}
	return recoveryChallengeFromEnt(row), nil
}

func (r *EntRecoveryChallengeRepository) MarkUsed(ctx context.Context, id string, usedAt time.Time) error {
	n, err := r.client.RecoveryChallenge.Update().
		Where(
			recoverychallenge.IDEQ(id),
			recoverychallenge.UsedAtIsNil(),
		).
		SetUsedAt(usedAt).
		Save(ctx)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

func (r *EntRecoveryChallengeRepository) InvalidateActiveByUserAndKind(ctx context.Context, userID, kind string) error {
	now := time.Now().UTC()
	_, err := r.client.RecoveryChallenge.Update().
		Where(
			recoverychallenge.UserIDEQ(userID),
			recoverychallenge.KindEQ(recoverychallenge.Kind(kind)),
			recoverychallenge.UsedAtIsNil(),
			recoverychallenge.ExpiresAtGT(now),
		).
		SetUsedAt(now).
		Save(ctx)
	return err
}

func recoveryChallengeFromEnt(row *ent.RecoveryChallenge) RecoveryChallenge {
	return RecoveryChallenge{
		ID:         row.ID,
		UserID:     row.UserID,
		Kind:       string(row.Kind),
		SecretHash: row.SecretHash,
		ExpiresAt:  row.ExpiresAt,
		UsedAt:     row.UsedAt,
		CreatedAt:  row.CreatedAt,
	}
}
