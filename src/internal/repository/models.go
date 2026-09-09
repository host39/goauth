package repository

import (
	"time"

	"github.com/atb00ker/goauth/src/db/roles"
)

// Role values stored on users.
const (
	RoleUser          = roles.User
	RoleManager       = roles.Manager
	RoleAdministrator = roles.Administrator
)

// ValidRole reports whether role is one of the known role values.
func ValidRole(role string) bool {
	return roles.Valid(role)
}

// User is a domain user record.
type User struct {
	ID                    string
	Username              string
	PasswordHash          string
	SRPSalt               string
	SRPVerifier           string
	Role                  string
	CreatedAt             time.Time
	MFAEnabled            bool
	TOTPSecretCiphertext  *string
	TOTPSecretNonce       *string
	TOTPConfirmedAt       *time.Time
	TOTPPendingCiphertext *string
	TOTPPendingNonce      *string
	MFAFailedCount        int
	MFALockedUntil        *time.Time
	TOTPLastStep          *int64
	RecoveryEmailHash     *string
	RecoveryEmailSetAt    *time.Time
}

// E2EEProfileRecord is optional E2EE profile material loaded from storage.
type E2EEProfileRecord struct {
	Name *string
}

// HasE2EEVault reports whether vault wrap material is present (at least one slot).
func HasE2EEVault(slotCount int) bool {
	return slotCount >= 1
}

// HasE2EEName reports whether encrypted name material is present.
func (r E2EEProfileRecord) HasE2EEName() bool {
	return r.Name != nil && *r.Name != ""
}

// E2EEVaultSlot is an opaque vault decryption slot wrapping the client DEK.
type E2EEVaultSlot struct {
	ID           string
	UserID       string
	SlotType     string
	Salt         string
	WrapBlob     string
	CredentialID []byte
	Label        string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// RefreshToken is a domain refresh token record.
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
	AuthAMR   string
	AuthACR   string
}

// MFARecoveryCode is a hashed one-time recovery code.
type MFARecoveryCode struct {
	ID        string
	UserID    string
	CodeHash  string
	UsedAt    *time.Time
	CreatedAt time.Time
}

// WebAuthnCredential is a registered passkey.
type WebAuthnCredential struct {
	ID              string
	UserID          string
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	Transport       string
	SignCount       uint32
	BackupEligible  bool
	BackupState     bool
	Name            string
	AAGUID          []byte
	CreatedAt       time.Time
}

// WebAuthnSession stores ceremony state between begin/finish.
type WebAuthnSession struct {
	ID          string
	UserID      string
	SessionData []byte
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// RecoveryChallenge is a password-reset or advanced-recovery challenge.
type RecoveryChallenge struct {
	ID         string
	UserID     string
	Kind       string
	SecretHash string
	ExpiresAt  time.Time
	UsedAt     *time.Time
	CreatedAt  time.Time
}
