package repository

import (
	"context"
	"errors"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/db/ent/user"
)

// EntUserRepository implements UserRepository with Ent.
type EntUserRepository struct {
	client *ent.Client
}

// NewEntUserRepository constructs an Ent-backed user repository.
func NewEntUserRepository(client *ent.Client) *EntUserRepository {
	return &EntUserRepository{client: client}
}

func (r *EntUserRepository) Create(ctx context.Context, u User) (User, error) {
	username := NormalizeUsername(u.Username)
	role := u.Role
	if role == "" {
		role = RoleUser
	}
	row, err := r.client.User.Create().
		SetID(u.ID).
		SetUsername(username).
		SetPasswordHash(u.PasswordHash).
		SetSrpSalt(u.SRPSalt).
		SetSrpVerifier(u.SRPVerifier).
		SetRole(user.Role(role)).
		SetCreatedAt(u.CreatedAt).
		Save(ctx)
	if err != nil {
		return User{}, mapConstraint(err)
	}
	return userFromEnt(row), nil
}

func (r *EntUserRepository) GetByID(ctx context.Context, id string) (User, error) {
	row, err := r.client.User.Get(ctx, id)
	if err != nil {
		return User{}, mapNotFound(err)
	}
	return userFromEnt(row), nil
}

func (r *EntUserRepository) GetByUsername(ctx context.Context, username string) (User, error) {
	row, err := r.client.User.Query().
		Where(user.UsernameEQ(NormalizeUsername(username))).
		Only(ctx)
	if err != nil {
		return User{}, mapNotFound(err)
	}
	return userFromEnt(row), nil
}

func (r *EntUserRepository) List(ctx context.Context, params UserListParams) (UserListResult, error) {
	query := r.client.User.Query()
	if params.Filters.MFAEnabled != nil {
		query = query.Where(user.MfaEnabledEQ(*params.Filters.MFAEnabled))
	}
	if params.Search != "" {
		query = query.Where(user.UsernameContains(NormalizeUsername(params.Search)))
	}
	if params.Filters.Role != "" {
		query = query.Where(user.RoleEQ(user.Role(params.Filters.Role)))
	}

	total, err := query.Clone().Count(ctx)
	if err != nil {
		return UserListResult{}, err
	}

	rows, err := query.
		Order(user.ByCreatedAt(sql.OrderDesc()), user.ByID(sql.OrderDesc())).
		Offset(params.Pagination.Offset).
		Limit(params.Pagination.Limit).
		All(ctx)
	if err != nil {
		return UserListResult{}, err
	}

	out := make([]User, 0, len(rows))
	for _, row := range rows {
		out = append(out, userFromEnt(row))
	}
	return UserListResult{Users: out, Total: total}, nil
}

func (r *EntUserRepository) Delete(ctx context.Context, id string) error {
	err := r.client.User.DeleteOneID(id).Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) UpdateRole(ctx context.Context, id, role string) error {
	err := r.client.User.UpdateOneID(id).SetRole(user.Role(role)).Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) UpdateUsername(ctx context.Context, id, username string) error {
	err := r.client.User.UpdateOneID(id).SetUsername(NormalizeUsername(username)).Exec(ctx)
	if err != nil {
		if mapped := mapConstraint(err); errors.Is(mapped, ErrConflict) {
			return mapped
		}
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) UpdateCredentials(ctx context.Context, id, passwordHash, srpSalt, srpVerifier string) error {
	err := r.client.User.UpdateOneID(id).
		SetPasswordHash(passwordHash).
		SetSrpSalt(srpSalt).
		SetSrpVerifier(srpVerifier).
		Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) UpdateMFAState(ctx context.Context, id string, patch MFAStatePatch) error {
	upd := r.client.User.UpdateOneID(id)
	if patch.MFAEnabled != nil {
		upd = upd.SetMfaEnabled(*patch.MFAEnabled)
	}
	if patch.TOTPConfirmedAt != nil {
		upd = upd.SetNillableTotpConfirmedAt(patch.TOTPConfirmedAt)
	}
	if patch.TOTPPendingCiphertext != nil {
		upd = upd.SetNillableTotpPendingCiphertext(patch.TOTPPendingCiphertext)
	}
	if patch.TOTPPendingNonce != nil {
		upd = upd.SetNillableTotpPendingNonce(patch.TOTPPendingNonce)
	}
	if patch.PromoteTOTPPending {
		row, err := r.client.User.Get(ctx, id)
		if err != nil {
			return mapNotFound(err)
		}
		if row.TotpPendingCiphertext == nil || row.TotpPendingNonce == nil {
			return ErrNotFound
		}
		upd = upd.
			SetTotpSecretCiphertext(*row.TotpPendingCiphertext).
			SetTotpSecretNonce(*row.TotpPendingNonce).
			ClearTotpPendingCiphertext().
			ClearTotpPendingNonce()
	}
	if patch.ClearTOTP {
		upd = upd.
			ClearTotpSecretCiphertext().
			ClearTotpSecretNonce().
			ClearTotpConfirmedAt().
			ClearTotpLastStep().
			ClearTotpPendingCiphertext().
			ClearTotpPendingNonce()
	}
	err := upd.Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) IncrementMFAFailures(ctx context.Context, id string, failedCount int, lockedUntil *time.Time) error {
	upd := r.client.User.UpdateOneID(id).SetMfaFailedCount(failedCount)
	if lockedUntil != nil {
		upd = upd.SetNillableMfaLockedUntil(lockedUntil)
	}
	err := upd.Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) ResetMFAFailures(ctx context.Context, id string) error {
	err := r.client.User.UpdateOneID(id).
		SetMfaFailedCount(0).
		ClearMfaLockedUntil().
		Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) SetTOTPLastStep(ctx context.Context, id string, step int64) error {
	err := r.client.User.UpdateOneID(id).SetTotpLastStep(step).Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) UpdateRecoveryEmail(ctx context.Context, id, emailHash string, setAt time.Time) error {
	err := r.client.User.UpdateOneID(id).
		SetRecoveryEmailHash(emailHash).
		SetRecoveryEmailSetAt(setAt).
		Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) ClearRecoveryEmail(ctx context.Context, id string) error {
	err := r.client.User.UpdateOneID(id).
		ClearRecoveryEmailHash().
		ClearRecoveryEmailSetAt().
		Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func (r *EntUserRepository) GetByIDWithE2EE(ctx context.Context, id string) (User, E2EEProfileRecord, error) {
	row, err := r.client.User.Get(ctx, id)
	if err != nil {
		return User{}, E2EEProfileRecord{}, mapNotFound(err)
	}
	return userFromEnt(row), e2eeProfileFromEnt(row), nil
}

func (r *EntUserRepository) UpdateE2EEName(ctx context.Context, id, nameBlob string) error {
	err := r.client.User.UpdateOneID(id).
		SetE2eeName(nameBlob).
		Exec(ctx)
	if err != nil {
		return mapNotFound(err)
	}
	return nil
}

func e2eeProfileFromEnt(row *ent.User) E2EEProfileRecord {
	record := E2EEProfileRecord{}
	if row.E2eeName != nil {
		record.Name = row.E2eeName
	}
	return record
}

func userFromEnt(row *ent.User) User {
	u := User{
		ID:             row.ID,
		Username:       row.Username,
		PasswordHash:   row.PasswordHash,
		SRPSalt:        row.SrpSalt,
		SRPVerifier:    row.SrpVerifier,
		Role:           string(row.Role),
		CreatedAt:      row.CreatedAt,
		MFAEnabled:     row.MfaEnabled,
		MFAFailedCount: row.MfaFailedCount,
	}
	if row.TotpSecretCiphertext != nil {
		u.TOTPSecretCiphertext = row.TotpSecretCiphertext
	}
	if row.TotpSecretNonce != nil {
		u.TOTPSecretNonce = row.TotpSecretNonce
	}
	if row.TotpConfirmedAt != nil {
		u.TOTPConfirmedAt = row.TotpConfirmedAt
	}
	if row.TotpPendingCiphertext != nil {
		u.TOTPPendingCiphertext = row.TotpPendingCiphertext
	}
	if row.TotpPendingNonce != nil {
		u.TOTPPendingNonce = row.TotpPendingNonce
	}
	if row.MfaLockedUntil != nil {
		u.MFALockedUntil = row.MfaLockedUntil
	}
	if row.TotpLastStep != nil {
		u.TOTPLastStep = row.TotpLastStep
	}
	if row.RecoveryEmailHash != nil {
		u.RecoveryEmailHash = row.RecoveryEmailHash
	}
	if row.RecoveryEmailSetAt != nil {
		u.RecoveryEmailSetAt = row.RecoveryEmailSetAt
	}
	return u
}

// NormalizeUsername lowercases and trims usernames for consistent lookups.
func NormalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}
