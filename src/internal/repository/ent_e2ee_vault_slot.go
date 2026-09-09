package repository

import (
	"context"
	"time"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/e2eevaultslot"
	"github.com/atb00ker/goauth/src/internal/e2ee"
)

type EntE2EEVaultSlotRepository struct {
	client *ent.Client
}

func NewEntE2EEVaultSlotRepository(client *ent.Client) *EntE2EEVaultSlotRepository {
	return &EntE2EEVaultSlotRepository{client: client}
}

func (r *EntE2EEVaultSlotRepository) ListByUser(ctx context.Context, userID string) ([]E2EEVaultSlot, error) {
	rows, err := r.client.E2EEVaultSlot.Query().
		Where(e2eevaultslot.UserIDEQ(userID)).
		Order(e2eevaultslot.ByCreatedAt()).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]E2EEVaultSlot, 0, len(rows))
	for _, row := range rows {
		out = append(out, vaultSlotFromEnt(row))
	}
	return out, nil
}

func (r *EntE2EEVaultSlotRepository) CountByUser(ctx context.Context, userID string) (int, error) {
	return r.client.E2EEVaultSlot.Query().
		Where(e2eevaultslot.UserIDEQ(userID)).
		Count(ctx)
}

func (r *EntE2EEVaultSlotRepository) GetByCredentialID(ctx context.Context, userID string, credentialID []byte) (E2EEVaultSlot, error) {
	row, err := r.client.E2EEVaultSlot.Query().
		Where(
			e2eevaultslot.UserIDEQ(userID),
			e2eevaultslot.SlotTypeEQ(slotTypeToEnt(e2ee.SlotTypeWebAuthnPRF)),
			e2eevaultslot.CredentialIDEQ(credentialID),
		).
		Only(ctx)
	if err != nil {
		return E2EEVaultSlot{}, mapNotFound(err)
	}
	return vaultSlotFromEnt(row), nil
}

func (r *EntE2EEVaultSlotRepository) HasVaultRecoverySlot(ctx context.Context, userID string) (bool, error) {
	count, err := r.client.E2EEVaultSlot.Query().
		Where(
			e2eevaultslot.UserIDEQ(userID),
			e2eevaultslot.SlotTypeIn(
				slotTypeToEnt(e2ee.SlotTypeRecoveryPhrase),
				slotTypeToEnt(e2ee.SlotTypeWebAuthnPRF),
			),
		).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r *EntE2EEVaultSlotRepository) Create(ctx context.Context, slot E2EEVaultSlot) (E2EEVaultSlot, error) {
	now := slot.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	updated := slot.UpdatedAt
	if updated.IsZero() {
		updated = now
	}
	create := r.client.E2EEVaultSlot.Create().
		SetID(slot.ID).
		SetUserID(slot.UserID).
		SetSlotType(slotTypeToEnt(slot.SlotType)).
		SetSalt(slot.Salt).
		SetWrapBlob(slot.WrapBlob).
		SetLabel(slot.Label).
		SetCreatedAt(now).
		SetUpdatedAt(updated)
	if len(slot.CredentialID) > 0 {
		create.SetCredentialID(slot.CredentialID)
	}
	row, err := create.Save(ctx)
	if err != nil {
		return E2EEVaultSlot{}, mapConstraint(err)
	}
	return vaultSlotFromEnt(row), nil
}

func (r *EntE2EEVaultSlotRepository) UpdateWrap(ctx context.Context, userID, slotID, salt, wrapBlob string, updatedAt time.Time) error {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	n, err := r.client.E2EEVaultSlot.Update().
		Where(
			e2eevaultslot.UserIDEQ(userID),
			e2eevaultslot.IDEQ(slotID),
		).
		SetSalt(salt).
		SetWrapBlob(wrapBlob).
		SetUpdatedAt(updatedAt).
		Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *EntE2EEVaultSlotRepository) Delete(ctx context.Context, userID, slotID string) error {
	n, err := r.client.E2EEVaultSlot.Delete().
		Where(
			e2eevaultslot.UserIDEQ(userID),
			e2eevaultslot.IDEQ(slotID),
		).
		Exec(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *EntE2EEVaultSlotRepository) DeleteByCredentialID(ctx context.Context, userID string, credentialID []byte) error {
	n, err := r.client.E2EEVaultSlot.Delete().
		Where(
			e2eevaultslot.UserIDEQ(userID),
			e2eevaultslot.SlotTypeEQ(slotTypeToEnt(e2ee.SlotTypeWebAuthnPRF)),
			e2eevaultslot.CredentialIDEQ(credentialID),
		).
		Exec(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func vaultSlotFromEnt(row *ent.E2EEVaultSlot) E2EEVaultSlot {
	slot := E2EEVaultSlot{
		ID:        row.ID,
		UserID:    row.UserID,
		SlotType:  string(row.SlotType),
		Salt:      row.Salt,
		WrapBlob:  row.WrapBlob,
		Label:     row.Label,
		CreatedAt: row.CreatedAt,
		UpdatedAt: row.UpdatedAt,
	}
	if row.CredentialID != nil {
		slot.CredentialID = append([]byte(nil), (*row.CredentialID)...)
	}
	return slot
}

func slotTypeToEnt(slotType string) e2eevaultslot.SlotType {
	return e2eevaultslot.SlotType(slotType)
}
