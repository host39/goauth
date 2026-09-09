package repository

import (
	"context"
	"fmt"

	"github.com/atb00ker/goauth/src/db/ent"
)

// EntTransactor implements Transactor with Ent.
type EntTransactor struct {
	client *ent.Client
}

// NewEntTransactor constructs an Ent-backed transactor.
func NewEntTransactor(client *ent.Client) *EntTransactor {
	return &EntTransactor{client: client}
}

// WithinTx begins a transaction, runs fn with tx-scoped repositories, and commits on success.
func (t *EntTransactor) WithinTx(ctx context.Context, fn func(ctx context.Context, repos TxRepos) error) error {
	tx, err := t.client.Tx(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	txClient := tx.Client()
	repos := TxRepos{
		Users:         NewEntUserRepository(txClient),
		Tokens:        NewEntRefreshTokenRepository(txClient),
		Challenges:    NewEntRecoveryChallengeRepository(txClient),
		WebAuthnCreds: NewEntWebAuthnCredentialRepository(txClient),
		RecoveryCodes: NewEntMFARecoveryCodeRepository(txClient),
		VaultSlots:    NewEntE2EEVaultSlotRepository(txClient),
	}
	if err := fn(ctx, repos); err != nil {
		if rerr := tx.Rollback(); rerr != nil {
			return fmt.Errorf("%w (rollback: %v)", err, rerr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}
