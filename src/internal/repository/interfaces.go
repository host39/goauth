package repository

import (
	"context"
	"time"
)

// UserListFilters narrows user list queries.
type UserListFilters struct {
	MFAEnabled *bool
	Role       string
}

// UserListParams filters and paginates user list queries.
type UserListParams struct {
	Pagination Pagination
	Filters    UserListFilters
	Search     string
}

// UserListResult is a paginated user list.
type UserListResult struct {
	Users []User
	Total int
}

// UserRepository persists application users.
type UserRepository interface {
	Create(ctx context.Context, user User) (User, error)
	GetByID(ctx context.Context, id string) (User, error)
	GetByUsername(ctx context.Context, username string) (User, error)
	List(ctx context.Context, params UserListParams) (UserListResult, error)
	Delete(ctx context.Context, id string) error
	UpdateRole(ctx context.Context, id, role string) error
	UpdateUsername(ctx context.Context, id, username string) error
	UpdateCredentials(ctx context.Context, id, passwordHash, srpSalt, srpVerifier string) error
	UpdateMFAState(ctx context.Context, id string, patch MFAStatePatch) error
	IncrementMFAFailures(ctx context.Context, id string, failedCount int, lockedUntil *time.Time) error
	ResetMFAFailures(ctx context.Context, id string) error
	SetTOTPLastStep(ctx context.Context, id string, step int64) error
	UpdateRecoveryEmail(ctx context.Context, id, emailHash string, setAt time.Time) error
	ClearRecoveryEmail(ctx context.Context, id string) error
	GetByIDWithE2EE(ctx context.Context, id string) (User, E2EEProfileRecord, error)
	UpdateE2EEName(ctx context.Context, id, nameBlob string) error
}

// E2EEVaultSlotRepository persists opaque vault decryption slots.
type E2EEVaultSlotRepository interface {
	ListByUser(ctx context.Context, userID string) ([]E2EEVaultSlot, error)
	CountByUser(ctx context.Context, userID string) (int, error)
	GetByCredentialID(ctx context.Context, userID string, credentialID []byte) (E2EEVaultSlot, error)
	HasVaultRecoverySlot(ctx context.Context, userID string) (bool, error)
	Create(ctx context.Context, slot E2EEVaultSlot) (E2EEVaultSlot, error)
	UpdateWrap(ctx context.Context, userID, slotID, salt, wrapBlob string, updatedAt time.Time) error
	Delete(ctx context.Context, userID, slotID string) error
	DeleteByCredentialID(ctx context.Context, userID string, credentialID []byte) error
}

// MFAStatePatch updates MFA-related user fields.
type MFAStatePatch struct {
	MFAEnabled            *bool
	TOTPConfirmedAt       *time.Time
	TOTPPendingCiphertext *string
	TOTPPendingNonce      *string
	ClearTOTP             bool
	PromoteTOTPPending    bool
}

// MFARecoveryCodeRepository persists hashed recovery codes.
type MFARecoveryCodeRepository interface {
	CreateBatch(ctx context.Context, codes []MFARecoveryCode) error
	CountUnusedByUser(ctx context.Context, userID string) (int, error)
	ConsumeByHash(ctx context.Context, userID, codeHash string) error
	DeleteAllForUser(ctx context.Context, userID string) error
}

// WebAuthnCredentialRepository persists passkey credentials.
type WebAuthnCredentialRepository interface {
	Create(ctx context.Context, cred WebAuthnCredential) (WebAuthnCredential, error)
	ListByUser(ctx context.Context, userID string) ([]WebAuthnCredential, error)
	GetByID(ctx context.Context, id string) (WebAuthnCredential, error)
	GetByCredentialID(ctx context.Context, userID string, credentialID []byte) (WebAuthnCredential, error)
	UpdateAuthenticatorState(ctx context.Context, id string, signCount uint32, backupState bool) error
	Delete(ctx context.Context, id string) error
	DeleteAllForUser(ctx context.Context, userID string) error
	CountByUser(ctx context.Context, userID string) (int, error)
}

// WebAuthnSessionRepository stores ceremony session data.
type WebAuthnSessionRepository interface {
	Create(ctx context.Context, session WebAuthnSession) (WebAuthnSession, error)
	GetByID(ctx context.Context, id string) (WebAuthnSession, error)
	DeleteByID(ctx context.Context, id string) error
}

// RecoveryChallengeRepository persists recovery challenges.
type RecoveryChallengeRepository interface {
	Create(ctx context.Context, challenge RecoveryChallenge) (RecoveryChallenge, error)
	FindActiveByKindAndSecretHash(ctx context.Context, kind, secretHash string) (RecoveryChallenge, error)
	MarkUsed(ctx context.Context, id string, usedAt time.Time) error
	InvalidateActiveByUserAndKind(ctx context.Context, userID, kind string) error
}

// RefreshTokenRepository persists hashed refresh tokens.
type RefreshTokenRepository interface {
	Create(ctx context.Context, token RefreshToken) (RefreshToken, error)
	ConsumeRefresh(ctx context.Context, tokenHash string) (RefreshToken, error)
	DeleteByHash(ctx context.Context, tokenHash string) error
	DeleteAllForUser(ctx context.Context, userID string) error
}

// TxRepos are transaction-scoped repository handles.
type TxRepos struct {
	Users         UserRepository
	Tokens        RefreshTokenRepository
	Challenges    RecoveryChallengeRepository
	WebAuthnCreds WebAuthnCredentialRepository
	RecoveryCodes MFARecoveryCodeRepository
	VaultSlots    E2EEVaultSlotRepository
}

// Transactor runs work inside a single database transaction with tx-scoped repositories.
type Transactor interface {
	WithinTx(ctx context.Context, fn func(ctx context.Context, repos TxRepos) error) error
}
