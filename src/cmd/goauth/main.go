package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/atb00ker/goauth/src/internal/auth"
	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/database"
	"github.com/atb00ker/goauth/src/internal/limiter"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/mailer"
	"github.com/atb00ker/goauth/src/internal/mfa"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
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

	client, err := database.Open(cfg)
	if err != nil {
		logger.Error("goauth.process.database.failed", logging.Err(err))
		os.Exit(1)
	}
	defer client.Close()

	tokens, err := token.NewManager(
		cfg.PrivateKeyPath,
		cfg.PublicKeyPath,
		cfg.Issuer,
		cfg.Audience,
		cfg.AccessTTL,
		cfg.RefreshTTL,
		cfg.MFATokenTTL,
	)
	if err != nil {
		logger.Error("goauth.process.token.failed", logging.Err(err))
		os.Exit(1)
	}

	var encryptor *mfa.Encryptor
	if len(cfg.MFAEncryptionKey) > 0 {
		encryptor, err = mfa.NewEncryptor(cfg.MFAEncryptionKey)
		if err != nil {
			logger.Error("goauth.process.mfa.failed", logging.Err(err))
			os.Exit(1)
		}
	}

	webauthn, err := mfa.NewWebAuthn(cfg.WebAuthnRPDisplayName, cfg.WebAuthnRPID, cfg.WebAuthnRPOrigins)
	if err != nil {
		logger.Error("goauth.process.webauthn.failed", logging.Err(err))
		os.Exit(1)
	}

	mail, err := mailer.NewFromConfig(cfg)
	if err != nil {
		logger.Error("goauth.process.mailer.failed", logging.Err(err))
		os.Exit(1)
	}
	if mail.Enabled() {
		if cfg.SMTPEnabled() {
			logger.Info("goauth.mailer.outbound.enabled", slog.String("smtp_host", cfg.SMTPHost))
		} else {
			logger.Info("goauth.mailer.outbound.enabled", slog.String("transport", "console"))
		}
	}

	users := repository.NewEntUserRepository(client.Ent)
	vaultSlots := repository.NewEntE2EEVaultSlotRepository(client.Ent)
	refresh := repository.NewEntRefreshTokenRepository(client.Ent)
	recovery := repository.NewEntMFARecoveryCodeRepository(client.Ent)
	webauthnCreds := repository.NewEntWebAuthnCredentialRepository(client.Ent)
	webauthnSessions := repository.NewEntWebAuthnSessionRepository(client.Ent)
	challenges := repository.NewEntRecoveryChallengeRepository(client.Ent)
	tx := repository.NewEntTransactor(client.Ent)

	var recoveryMail mailer.Mailer
	if mail.Enabled() {
		recoveryMail = mail
	}

	var stores auth.SecurityStores
	if cfg.KVStoreURL != "" {
		kvClient, err := limiter.Connect(cfg.KVStoreURL)
		if err != nil {
			logger.Error("goauth.kvstore.connect.failed", logging.Err(err))
			os.Exit(1)
		}
		defer kvClient.Close()
		stores = auth.SecurityStores{
			RateLimiter:     limiter.NewRedisRateLimiter(kvClient, cfg.AuthRateLimit, cfg.AuthRateWindow),
			PasswordLockout: limiter.NewRedisPasswordLockout(kvClient, cfg.MFAMaxFailures, cfg.MFALockoutTTL),
			MFATokens:       limiter.NewRedisMFATokenStore(kvClient),
			LoginChallenges: limiter.NewRedisLoginChallengeStore(kvClient),
		}
		logger.Info("goauth.kvstore.rate-limit.enabled")
	}

	srv := auth.NewServer(users, vaultSlots, refresh, recovery, webauthnCreds, webauthnSessions, tx, tokens, cfg, logger, encryptor, webauthn, recoveryMail, challenges, stores)

	addr := cfg.ListenAddr()
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	go func() {
		logger.Info("goauth.process.server.started", slog.String("addr", addr), slog.String("app_env", cfg.AppEnv))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("goauth.process.server.failed", logging.Err(err))
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		logger.Error("goauth.process.shutdown.failed", logging.Err(err))
	}
	logger.Info("goauth.process.server.finished")
}
