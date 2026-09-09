package support

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/database"
)

func OpenForTest(ctx context.Context) (*database.Client, error) {
	cfg, err := config.LoadRuntime()
	if err != nil {
		return nil, fmt.Errorf("load test config: %w", err)
	}
	client, err := database.Open(cfg)
	if err != nil {
		return nil, err
	}
	if err := resetTestSchema(ctx, cfg); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("reset test schema: %w", err)
	}
	return client, nil
}

func resetTestSchema(ctx context.Context, cfg config.Config) error {
	dsn, err := cfg.DatabaseURL()
	if err != nil {
		return err
	}
	db, err := sql.Open(cfg.DriverName(), dsn)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	tables := []string{
		"e2ee_vault_slots",
		"recovery_challenges",
		"webauthn_sessions",
		"webauthn_credentials",
		"mfa_recovery_codes",
		"refresh_tokens",
		"users",
	}
	query := "TRUNCATE TABLE " + joinTables(tables) + " RESTART IDENTITY CASCADE"
	if _, err := db.ExecContext(ctx, query); err != nil {
		return fmt.Errorf("truncate tables: %w", err)
	}
	return nil
}

func joinTables(tables []string) string {
	out := ""
	for i, table := range tables {
		if i > 0 {
			out += ", "
		}
		out += table
	}
	return out
}
