package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/database"
	"github.com/atb00ker/goauth/src/internal/logging"
)

func main() {
	cfg, err := config.LoadRuntime()
	if err != nil {
		slog.Error("goauth.process.config.failed", logging.Err(err))
		os.Exit(1)
	}

	logger, err := logging.New(cfg)
	if err != nil {
		slog.Error("goauth.process.logger.failed", logging.Err(err))
		os.Exit(1)
	}
	slog.SetDefault(logger)

	if err := database.ApplyMigrations(context.Background(), cfg); err != nil {
		logger.Error("goauth.db.migrate.failed", logging.Err(err))
		os.Exit(1)
	}
	logger.Info("goauth.db.migrate.applied")
}
