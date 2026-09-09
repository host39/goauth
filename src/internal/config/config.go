package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/db/roles"
)

const (
	AppEnvLocal      = "local"
	AppEnvProduction = "production"
)

// Config holds runtime settings for GoAuth.
type Config struct {
	Host                     string
	Port                     string
	PostgresUser             string
	PostgresPassword         string
	PostgresHost             string
	PostgresPort             string
	PostgresDatabase         string
	PostgresSSLMode          string
	Issuer                   string
	Audience                 string
	AccessTTL                time.Duration
	RefreshTTL               time.Duration
	PrivateKeyPath           string
	PublicKeyPath            string
	CORSAllowOrigins         []string
	AppEnv                   string
	MFARequiredRoles         map[string]struct{}
	MFAEncryptionKey         []byte
	WebAuthnRPDisplayName    string
	WebAuthnRPID             string
	WebAuthnRPOrigins        []string
	MFAMaxFailures           int
	MFALockoutTTL            time.Duration
	MFATokenTTL              time.Duration
	MFATOTPSkew              int
	SMTPHost                 string
	SMTPPort                 int
	SMTPUsername             string
	SMTPPassword             string
	SMTPFrom                 string
	SMTPFromName             string
	SMTPTLSMode              string
	RecoveryPasswordTokenTTL time.Duration
	RecoveryAdvancedTokenTTL time.Duration
	RecoveryAppBaseURL       string
	LogLevel                 string
	KVStoreURL               string
	LoginChallengeTTL        time.Duration
	AuthRateLimit            int
	AuthRateWindow           time.Duration
}

// LoadRuntime loads dotenv and builds Config.
func LoadRuntime() (Config, error) {
	if err := LoadDotEnv(); err != nil {
		return Config{}, err
	}
	return load()
}

// load reads configuration from the environment with sensible defaults.
func load() (Config, error) {
	cfg := Config{
		Host:             envOr("HOST", "127.0.0.1"),
		Port:             envOr("PORT", "8100"),
		PostgresUser:     os.Getenv("POSTGRES_USER"),
		PostgresPassword: os.Getenv("POSTGRES_PASSWORD"),
		PostgresHost:     envOr("POSTGRES_HOST", "localhost"),
		PostgresPort:     envOr("POSTGRES_PORT", "5450"),
		PostgresDatabase: os.Getenv("POSTGRES_DATABASE"),
		PostgresSSLMode:  envOr("POSTGRES_SSLMODE", "disable"),
		Issuer:           envOr("JWT_ISSUER", "goauth"),
		Audience:         envOr("JWT_AUDIENCE", "goauth"),
		PrivateKeyPath:   envOr("ED25519_PRIVATE_KEY_PATH", "./data/ed25519_private.pem"),
		PublicKeyPath:    envOr("ED25519_PUBLIC_KEY_PATH", "./data/ed25519_public.pem"),
	}

	if cfg.PostgresUser == "" || cfg.PostgresDatabase == "" {
		return Config{}, fmt.Errorf("POSTGRES_USER and POSTGRES_DATABASE are required")
	}

	accessTTL, err := time.ParseDuration(envOr("ACCESS_TTL", "15m"))
	if err != nil {
		return Config{}, fmt.Errorf("ACCESS_TTL: %w", err)
	}
	cfg.AccessTTL = accessTTL

	refreshTTL, err := time.ParseDuration(envOr("REFRESH_TTL", "720h"))
	if err != nil {
		return Config{}, fmt.Errorf("REFRESH_TTL: %w", err)
	}
	cfg.RefreshTTL = refreshTTL

	origins := strings.TrimSpace(os.Getenv("CORS_ALLOW_ORIGINS"))
	if origins != "" {
		cfg.CORSAllowOrigins = splitCSV(origins)
	}

	appEnv := strings.ToLower(strings.TrimSpace(envOr("APP_ENV", AppEnvProduction)))
	if appEnv != AppEnvLocal && appEnv != AppEnvProduction {
		return Config{}, fmt.Errorf("APP_ENV must be %q or %q", AppEnvLocal, AppEnvProduction)
	}
	cfg.AppEnv = appEnv

	mfaRolesEnv := strings.TrimSpace(os.Getenv("MFA_REQUIRED_ROLES"))
	if mfaRolesEnv == "" {
		if appEnv == AppEnvLocal {
			cfg.MFARequiredRoles = map[string]struct{}{}
		} else {
			cfg.MFARequiredRoles = map[string]struct{}{
				roles.User:          {},
				roles.Manager:       {},
				roles.Administrator: {},
			}
		}
	} else {
		cfg.MFARequiredRoles, err = parseRoleSet(mfaRolesEnv)
		if err != nil {
			return Config{}, err
		}
	}

	keyB64 := strings.TrimSpace(os.Getenv("MFA_ENCRYPTION_KEY"))
	if keyB64 != "" {
		cfg.MFAEncryptionKey, err = base64.RawURLEncoding.DecodeString(keyB64)
		if err != nil {
			return Config{}, fmt.Errorf("MFA_ENCRYPTION_KEY: invalid base64url: %w", err)
		}
		if len(cfg.MFAEncryptionKey) != 32 {
			return Config{}, fmt.Errorf("MFA_ENCRYPTION_KEY must decode to 32 bytes")
		}
	} else if appEnv != AppEnvLocal {
		return Config{}, fmt.Errorf("MFA_ENCRYPTION_KEY is required when APP_ENV is not local")
	}

	cfg.WebAuthnRPDisplayName = envOr("WEBAUTHN_RP_DISPLAY_NAME", "GoAuth")
	cfg.WebAuthnRPID = envOr("WEBAUTHN_RP_ID", "localhost")
	if origins := strings.TrimSpace(os.Getenv("WEBAUTHN_RP_ORIGINS")); origins != "" {
		cfg.WebAuthnRPOrigins = splitCSV(origins)
	} else {
		cfg.WebAuthnRPOrigins = []string{
			"http://localhost:3000",
			"http://127.0.0.1:3000",
			"http://localhost:8100",
			"http://127.0.0.1:8100",
		}
	}

	maxFailures, err := parsePositiveInt(envOr("MFA_MAX_FAILURES", "5"))
	if err != nil {
		return Config{}, fmt.Errorf("MFA_MAX_FAILURES: %w", err)
	}
	cfg.MFAMaxFailures = maxFailures

	lockoutTTL, err := time.ParseDuration(envOr("MFA_LOCKOUT_TTL", "15m"))
	if err != nil {
		return Config{}, fmt.Errorf("MFA_LOCKOUT_TTL: %w", err)
	}
	cfg.MFALockoutTTL = lockoutTTL

	mfaTokenTTL, err := time.ParseDuration(envOr("MFA_TOKEN_TTL", "5m"))
	if err != nil {
		return Config{}, fmt.Errorf("MFA_TOKEN_TTL: %w", err)
	}
	cfg.MFATokenTTL = mfaTokenTTL

	totpSkew, err := parseNonNegativeInt(envOr("MFA_TOTP_SKEW", "1"))
	if err != nil {
		return Config{}, fmt.Errorf("MFA_TOTP_SKEW: %w", err)
	}
	if totpSkew > 10 {
		return Config{}, fmt.Errorf("MFA_TOTP_SKEW: must be <= 10")
	}
	cfg.MFATOTPSkew = totpSkew

	cfg.KVStoreURL = strings.TrimSpace(os.Getenv("KVSTORE_URL"))

	loginChallengeTTL, err := time.ParseDuration(envOr("LOGIN_CHALLENGE_TTL", "120s"))
	if err != nil {
		return Config{}, fmt.Errorf("LOGIN_CHALLENGE_TTL: %w", err)
	}
	cfg.LoginChallengeTTL = loginChallengeTTL

	cfg.SMTPHost = strings.TrimSpace(os.Getenv("SMTP_HOST"))
	if cfg.SMTPHost != "" {
		portRaw := strings.TrimSpace(os.Getenv("SMTP_PORT"))
		if portRaw != "" {
			port, err := parsePositiveInt(portRaw)
			if err != nil {
				return Config{}, fmt.Errorf("SMTP_PORT: %w", err)
			}
			cfg.SMTPPort = port
		}

		cfg.SMTPUsername = os.Getenv("SMTP_USERNAME")
		cfg.SMTPPassword = os.Getenv("SMTP_PASSWORD")
		cfg.SMTPFrom = strings.TrimSpace(os.Getenv("SMTP_FROM"))
		if cfg.SMTPFrom == "" {
			return Config{}, fmt.Errorf("SMTP_FROM is required when SMTP_HOST is set")
		}
		cfg.SMTPFromName = strings.TrimSpace(os.Getenv("SMTP_FROM_NAME"))
		cfg.SMTPTLSMode = strings.ToLower(strings.TrimSpace(envOr("SMTP_TLS_MODE", "starttls")))
		switch cfg.SMTPTLSMode {
		case "starttls", "ssl":
		default:
			return Config{}, fmt.Errorf("SMTP_TLS_MODE must be starttls or ssl")
		}
	}

	passwordTTL, err := time.ParseDuration(envOr("RECOVERY_PASSWORD_TOKEN_TTL", "1h"))
	if err != nil {
		return Config{}, fmt.Errorf("RECOVERY_PASSWORD_TOKEN_TTL: %w", err)
	}
	cfg.RecoveryPasswordTokenTTL = passwordTTL

	advancedTTL, err := time.ParseDuration(envOr("RECOVERY_ADVANCED_TOKEN_TTL", "30m"))
	if err != nil {
		return Config{}, fmt.Errorf("RECOVERY_ADVANCED_TOKEN_TTL: %w", err)
	}
	cfg.RecoveryAdvancedTokenTTL = advancedTTL
	cfg.RecoveryAppBaseURL = strings.TrimRight(strings.TrimSpace(os.Getenv("RECOVERY_APP_BASE_URL")), "/")

	authRateLimit, err := parsePositiveInt(envOr("AUTH_RATE_LIMIT", "20"))
	if err != nil {
		return Config{}, fmt.Errorf("AUTH_RATE_LIMIT: %w", err)
	}
	cfg.AuthRateLimit = authRateLimit
	authRateWindow, err := time.ParseDuration(envOr("AUTH_RATE_WINDOW", "1m"))
	if err != nil {
		return Config{}, fmt.Errorf("AUTH_RATE_WINDOW: %w", err)
	}
	if authRateWindow <= 0 {
		return Config{}, fmt.Errorf("AUTH_RATE_WINDOW must be > 0")
	}
	cfg.AuthRateWindow = authRateWindow

	logLevel := strings.ToLower(strings.TrimSpace(envOr("LOG_LEVEL", "info")))
	switch logLevel {
	case "debug", "info", "warn", "error":
		cfg.LogLevel = logLevel
	default:
		return Config{}, fmt.Errorf("LOG_LEVEL must be debug, info, warn, or error")
	}

	if cfg.AppEnv == AppEnvProduction {
		for _, origin := range cfg.CORSAllowOrigins {
			if origin == "*" {
				return Config{}, fmt.Errorf("CORS_ALLOW_ORIGINS must not include * when APP_ENV is production")
			}
		}
		mode := strings.ToLower(strings.TrimSpace(cfg.PostgresSSLMode))
		if mode == "" || mode == "disable" {
			return Config{}, fmt.Errorf("POSTGRES_SSLMODE must not be disable when APP_ENV is production")
		}
	}

	return cfg, nil
}

// MFARequiredForRole reports whether the role must complete MFA before receiving tokens.
func (c Config) MFARequiredForRole(role string) bool {
	_, ok := c.MFARequiredRoles[role]
	return ok
}

// SMTPEnabled reports whether outbound email is configured.
func (c Config) SMTPEnabled() bool {
	return strings.TrimSpace(c.SMTPHost) != ""
}

func parseRoleSet(raw string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	for _, part := range splitCSV(raw) {
		if !roles.Valid(part) {
			return nil, fmt.Errorf("MFA_REQUIRED_ROLES contains invalid role %q", part)
		}
		out[part] = struct{}{}
	}
	return out, nil
}

func splitCSV(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parsePositiveInt(raw string) (int, error) {
	n, err := parseNonNegativeInt(raw)
	if err != nil {
		return 0, err
	}
	if n < 1 {
		return 0, fmt.Errorf("must be >= 1")
	}
	return n, nil
}

func parseNonNegativeInt(raw string) (int, error) {
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, fmt.Errorf("must be >= 0")
	}
	return n, nil
}

// ListenAddr returns host:port for http.ListenAndServe.
func (c Config) ListenAddr() string {
	return net.JoinHostPort(c.Host, c.Port)
}

// DriverName returns the database/sql driver name for Ent.
func (c Config) DriverName() string {
	return "pgx"
}

// DatabaseURL builds a PostgreSQL DSN for Ent.
func (c Config) DatabaseURL() (string, error) {
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.PostgresUser, c.PostgresPassword),
		Host:   net.JoinHostPort(c.PostgresHost, c.PostgresPort),
		Path:   "/" + c.PostgresDatabase,
	}
	q := u.Query()
	q.Set("sslmode", c.PostgresSSLMode)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
