package database

import (
	"database/sql"
	"fmt"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"

	"github.com/atb00ker/goauth/src/db/ent"
	"github.com/atb00ker/goauth/src/internal/config"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const postgresMaxOpenConns = 10

type Client struct {
	Ent *ent.Client
}

func Open(cfg config.Config) (*Client, error) {
	dsn, err := cfg.DatabaseURL()
	if err != nil {
		return nil, err
	}

	sqlDB, err := sql.Open(cfg.DriverName(), dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	sqlDB.SetMaxOpenConns(postgresMaxOpenConns)

	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	drv := entsql.OpenDB(dialect.Postgres, sqlDB)
	client := ent.NewClient(ent.Driver(drv))
	return &Client{Ent: client}, nil
}

func (c *Client) Close() error {
	if c.Ent == nil {
		return nil
	}
	return c.Ent.Close()
}
