package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/database"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/internal/username"
	"github.com/google/uuid"
)

const (
	createUserUsernameEnv = "CREATEUSER_USERNAME"
	createUserPasswordEnv = "CREATEUSER_PASSWORD"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: createuser [-username USERNAME]\n")
		fmt.Fprintf(os.Stderr, "Creates an administrator account (bootstrap / recovery).\n")
		fmt.Fprintf(os.Stderr, "Username is read from -username or %s (via .env / environment).\n", createUserUsernameEnv)
		fmt.Fprintf(os.Stderr, "Password is read from %s or an interactive prompt (not argv).\n\n", createUserPasswordEnv)
		flag.PrintDefaults()
	}

	usernameFlag := flag.String("username", "", "administrator username (overrides "+createUserUsernameEnv+")")
	flag.Parse()

	if err := config.LoadDotEnv(); err != nil {
		slog.Error("goauth.process.createuser.failed", logging.Err(err))
		os.Exit(1)
	}

	name := strings.TrimSpace(*usernameFlag)
	if name == "" {
		name = strings.TrimSpace(os.Getenv(createUserUsernameEnv))
	}
	if name == "" {
		fmt.Fprintf(os.Stderr, "%s is required (set in .env, the environment, or pass -username).\n", createUserUsernameEnv)
		os.Exit(1)
	}

	password, err := readPassword()
	if err != nil {
		slog.Error("goauth.process.createuser.failed", logging.Err(err))
		os.Exit(1)
	}

	if err := run(name, password); err != nil {
		slog.Error("goauth.process.createuser.failed", logging.Err(err))
		os.Exit(1)
	}
}

func readPassword() (string, error) {
	if v := strings.TrimSpace(os.Getenv(createUserPasswordEnv)); v != "" {
		return v, nil
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Password: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(b), nil
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

func run(name, password string) error {
	cfg, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	name = repository.NormalizeUsername(name)
	if err := validate(name, password, cfg.AppEnv); err != nil {
		return err
	}

	logger, err := logging.New(cfg)
	if err != nil {
		return fmt.Errorf("logger: %w", err)
	}
	slog.SetDefault(logger)

	client, err := database.Open(cfg)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer client.Close()

	creds, err := token.PrepareUserCredentials(password)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	users := repository.NewEntUserRepository(client.Ent)
	user, err := users.Create(context.Background(), repository.User{
		ID:           uuid.NewString(),
		Username:     name,
		PasswordHash: creds.PasswordHash,
		SRPSalt:      creds.SRPSalt,
		SRPVerifier:  creds.SRPVerifier,
		Role:         repository.RoleAdministrator,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, repository.ErrConflict) {
			fmt.Printf("administrator %s already exists, skipping\n", name)
			return nil
		}
		return err
	}

	fmt.Printf("created administrator %s (%s)\n", user.Username, user.ID)
	logger.Info("goauth.auth.admin.user-created", logging.Username(user.Username), logging.UserID(user.ID))
	return nil
}

func validate(name, password, appEnv string) error {
	if name == "" || password == "" {
		return errors.New("username and password are required")
	}
	if err := username.Validate(name); err != nil {
		return err
	}
	return token.ValidatePassword(password, appEnv)
}
