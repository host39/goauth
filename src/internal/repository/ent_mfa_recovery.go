package repository

import (
	"context"
	"time"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/mfarecoverycode"
)

type EntMFARecoveryCodeRepository struct {
	client *ent.Client
}

func NewEntMFARecoveryCodeRepository(client *ent.Client) *EntMFARecoveryCodeRepository {
	return &EntMFARecoveryCodeRepository{client: client}
}

func (r *EntMFARecoveryCodeRepository) CreateBatch(ctx context.Context, codes []MFARecoveryCode) error {
	bulk := make([]*ent.MFARecoveryCodeCreate, 0, len(codes))
	for _, c := range codes {
		bulk = append(bulk, r.client.MFARecoveryCode.Create().
			SetID(c.ID).
			SetUserID(c.UserID).
			SetCodeHash(c.CodeHash).
			SetCreatedAt(c.CreatedAt))
	}
	return r.client.MFARecoveryCode.CreateBulk(bulk...).Exec(ctx)
}

func (r *EntMFARecoveryCodeRepository) CountUnusedByUser(ctx context.Context, userID string) (int, error) {
	return r.client.MFARecoveryCode.Query().
		Where(
			mfarecoverycode.UserIDEQ(userID),
			mfarecoverycode.UsedAtIsNil(),
		).
		Count(ctx)
}

func (r *EntMFARecoveryCodeRepository) ConsumeByHash(ctx context.Context, userID, codeHash string) error {
	now := time.Now().UTC()
	n, err := r.client.MFARecoveryCode.Update().
		Where(
			mfarecoverycode.UserIDEQ(userID),
			mfarecoverycode.CodeHashEQ(codeHash),
			mfarecoverycode.UsedAtIsNil(),
		).
		SetUsedAt(now).
		Save(ctx)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

func (r *EntMFARecoveryCodeRepository) DeleteAllForUser(ctx context.Context, userID string) error {
	_, err := r.client.MFARecoveryCode.Delete().
		Where(mfarecoverycode.UserIDEQ(userID)).
		Exec(ctx)
	return err
}
