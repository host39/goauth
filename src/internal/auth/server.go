// Package auth implements the GoAuth HTTP authentication API.
//
// Sensitive operations use two step-up patterns:
//   - requireAAL2 — access token must have acr=aal2 when the user has MFA enabled
//     (password change, PATCH /me username, admin APIs).
//   - requireMFAStepUp — MFA proof when MFA is enabled; password when MFA is off on an
//     access-token session (TOTP begin, WebAuthn register, recovery generate). MFA challenge
//     tokens skip password (password already proven at login). Removals use MFA proof only.
//
// E2EE profile fields (e2ee_name, vault wrap) and recovery-email enrollment are MFA-orthogonal:
// Bearer (+ password for vault / recovery email) without AAL2 or MFA proof.
package auth

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/limiter"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/mailer"
	"github.com/atb00ker/goauth/src/internal/mfa"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
)

// SecurityStores holds optional shared rate-limit, password-lockout, and MFA-token burn stores.
// Nil fields use process-local memory implementations (suitable for local/dev and tests).
type SecurityStores struct {
	RateLimiter     limiter.RateLimiter
	PasswordLockout limiter.PasswordLockout
	MFATokens       limiter.MFATokenStore
	LoginChallenges limiter.LoginChallengeStore
}

// Server is the HTTP auth API.
type Server struct {
	users            repository.UserRepository
	vaultSlots       repository.E2EEVaultSlotRepository
	tokensDB         repository.RefreshTokenRepository
	recovery         repository.MFARecoveryCodeRepository
	webauthnCreds    repository.WebAuthnCredentialRepository
	webauthnSessions repository.WebAuthnSessionRepository
	tx               repository.Transactor
	tokens           *token.Manager
	cfg              config.Config
	encryptor        *mfa.Encryptor
	webauthn         *webauthn.WebAuthn
	recoveryMail     mailer.Mailer
	challenges       repository.RecoveryChallengeRepository
	cors             []string
	authLimiter      limiter.RateLimiter
	passwordLockout  limiter.PasswordLockout
	mfaTokens        limiter.MFATokenStore
	loginChallenges  limiter.LoginChallengeStore
	logger           *slog.Logger
	totpBeginLocks   [64]sync.Mutex
}

// NewServer constructs an auth Server backed by repositories.
func NewServer(
	users repository.UserRepository,
	vaultSlots repository.E2EEVaultSlotRepository,
	tokensDB repository.RefreshTokenRepository,
	recovery repository.MFARecoveryCodeRepository,
	webauthnCreds repository.WebAuthnCredentialRepository,
	webauthnSessions repository.WebAuthnSessionRepository,
	tx repository.Transactor,
	tokens *token.Manager,
	cfg config.Config,
	logger *slog.Logger,
	encryptor *mfa.Encryptor,
	webauthn *webauthn.WebAuthn,
	recoveryMail mailer.Mailer,
	challenges repository.RecoveryChallengeRepository,
	stores SecurityStores,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	defaults := defaultSecurityStores(cfg)
	if stores.RateLimiter == nil {
		stores.RateLimiter = defaults.RateLimiter
	}
	if stores.PasswordLockout == nil {
		stores.PasswordLockout = defaults.PasswordLockout
	}
	if stores.MFATokens == nil {
		stores.MFATokens = defaults.MFATokens
	}
	if stores.LoginChallenges == nil {
		stores.LoginChallenges = defaults.LoginChallenges
	}
	return &Server{
		users:            users,
		vaultSlots:       vaultSlots,
		tokensDB:         tokensDB,
		recovery:         recovery,
		webauthnCreds:    webauthnCreds,
		webauthnSessions: webauthnSessions,
		tx:               tx,
		tokens:           tokens,
		cfg:              cfg,
		encryptor:        encryptor,
		webauthn:         webauthn,
		recoveryMail:     recoveryMail,
		challenges:       challenges,
		cors:             cfg.CORSAllowOrigins,
		authLimiter:      stores.RateLimiter,
		passwordLockout:  stores.PasswordLockout,
		mfaTokens:        stores.MFATokens,
		loginChallenges:  stores.LoginChallenges,
		logger:           logger,
	}
}

// Handler returns the root HTTP handler with routes and CORS.
func (s *Server) Handler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /health", s.handleHealth)
	api.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	api.HandleFunc("POST /register", s.handleRegister)
	api.HandleFunc("GET /login/challenge", s.handleLoginChallenge)
	api.HandleFunc("POST /login/begin", s.handleLoginBegin)
	api.HandleFunc("POST /login/finish", s.handleLoginFinish)
	api.HandleFunc("POST /mfa/verify", s.handleMFAVerify)
	api.HandleFunc("POST /mfa/totp/begin", s.handleTOTPBegin)
	api.HandleFunc("POST /mfa/totp/confirm", s.handleTOTPConfirm)
	api.HandleFunc("DELETE /mfa/totp", s.handleTOTPDisable)
	api.HandleFunc("POST /mfa/webauthn/register/begin", s.handleWebAuthnRegisterBegin)
	api.HandleFunc("POST /mfa/webauthn/register/finish", s.handleWebAuthnRegisterFinish)
	api.HandleFunc("POST /mfa/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	api.HandleFunc("POST /mfa/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	api.HandleFunc("GET /mfa/webauthn/credentials", s.handleWebAuthnListCredentials)
	api.HandleFunc("DELETE /mfa/webauthn/credentials/{id}", s.handleWebAuthnDeleteCredential)
	api.HandleFunc("POST /mfa/recovery/generate", s.handleRecoveryGenerate)
	api.HandleFunc("DELETE /mfa/recovery", s.handleRecoveryClear)
	api.HandleFunc("PUT /recovery/email", s.handleRecoveryEmailSet)
	api.HandleFunc("DELETE /recovery/email", s.handleRecoveryEmailClear)
	api.HandleFunc("POST /recovery/password/begin", s.handleRecoveryPasswordBegin)
	api.HandleFunc("POST /recovery/password/complete", s.handleRecoveryPasswordComplete)
	api.HandleFunc("POST /recovery/password/webauthn/begin", s.handleRecoveryPasswordWebAuthnBegin)
	api.HandleFunc("POST /recovery/advanced/begin", s.handleRecoveryAdvancedBegin)
	api.HandleFunc("POST /recovery/advanced/context", s.handleRecoveryAdvancedContext)
	api.HandleFunc("POST /recovery/advanced/webauthn/begin", s.handleRecoveryAdvancedWebAuthnBegin)
	api.HandleFunc("POST /recovery/advanced/complete", s.handleRecoveryAdvancedComplete)
	api.HandleFunc("POST /refresh", s.handleRefresh)
	api.HandleFunc("POST /logout", s.handleLogout)
	api.HandleFunc("POST /password", s.handleChangePassword)
	api.HandleFunc("GET /me", s.handleMe)
	api.HandleFunc("PATCH /me", s.handlePatchMe)
	api.HandleFunc("POST /me/vault/initialize", s.handleVaultInitialize)
	api.HandleFunc("POST /me/vault/slots", s.handleVaultSlotCreate)
	api.HandleFunc("PUT /me/vault/slots/{id}", s.handleVaultSlotUpdate)
	api.HandleFunc("DELETE /me/vault/slots/{id}", s.handleVaultSlotDelete)
	api.HandleFunc("GET /users", s.handleListUsers)
	api.HandleFunc("DELETE /users/{id}", s.handleDeleteUser)
	api.HandleFunc("PATCH /users/{id}", s.handlePatchUser)

	root := http.NewServeMux()
	root.Handle(APIPrefix+"/", http.StripPrefix(APIPrefix, api))
	return s.withCORS(s.withAccessLog(root))
}

type meResponse struct {
	ID                   string              `json:"id"`
	Username             string              `json:"username"`
	Role                 string              `json:"role"`
	MFAEnabled           bool                `json:"mfa_enabled"`
	MFAMethods           []string            `json:"mfa_methods"`
	RecoveryCodesEnabled bool                `json:"recovery_codes_enabled"`
	RecoveryEmailEnabled bool                `json:"recovery_email_enabled"`
	RecoveryEmailSetAt   *time.Time          `json:"recovery_email_set_at,omitempty"`
	E2EEVaultInitialized bool                `json:"e2ee_vault_initialized"`
	E2EESlots            []vaultSlotResponse `json:"e2ee_slots"`
	E2EEName             *string             `json:"e2ee_name"`
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	body, err := s.tokens.JWKS()
	if err != nil {
		s.writeInternalError(w, r, "jwks error", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, err := s.bearerClaims(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	user, e2eeProfile, err := s.users.GetByIDWithE2EE(r.Context(), claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var (
		methods         []string
		recoveryEnabled bool
		slots           []repository.E2EEVaultSlot
	)
	g, gctx := errgroup.WithContext(r.Context())
	g.Go(func() error {
		var enrollErr error
		methods, recoveryEnabled, enrollErr = s.loadEnrolledFactors(gctx, user)
		return enrollErr
	})
	g.Go(func() error {
		var vaultErr error
		slots, vaultErr = s.vaultSlots.ListByUser(gctx, user.ID)
		return vaultErr
	})
	if err := g.Wait(); err != nil {
		s.writeInternalError(w, r, "profile lookup failed", err, logging.UserID(user.ID))
		return
	}

	var name *string
	if e2eeProfile.HasE2EEName() {
		name = e2eeProfile.Name
	}
	var recoveryEmailSetAt *time.Time
	if user.HasRecoveryEmail() {
		recoveryEmailSetAt = user.RecoveryEmailSetAt
	}

	writeSuccess(w, http.StatusOK, meResponse{
		ID:                   user.ID,
		Username:             user.Username,
		Role:                 user.Role,
		MFAEnabled:           user.MFAEnabled,
		MFAMethods:           methods,
		RecoveryCodesEnabled: recoveryEnabled,
		RecoveryEmailEnabled: user.HasRecoveryEmail(),
		RecoveryEmailSetAt:   recoveryEmailSetAt,
		E2EEVaultInitialized: repository.HasE2EEVault(len(slots)),
		E2EESlots:            vaultSlotsToResponse(slots),
		E2EEName:             name,
	})
}

func (s *Server) issuePair(ctx context.Context, tokensDB repository.RefreshTokenRepository, user repository.User, authCtx token.AuthContext) (token.Pair, error) {
	access, accessExp, err := s.tokens.IssueAccess(user.ID, user.Role, authCtx)
	if err != nil {
		return token.Pair{}, err
	}
	raw, hash, refreshExp, err := s.tokens.NewRefreshToken()
	if err != nil {
		return token.Pair{}, err
	}
	if _, err := tokensDB.Create(ctx, repository.RefreshToken{
		ID:        uuid.NewString(),
		UserID:    user.ID,
		TokenHash: hash,
		ExpiresAt: refreshExp,
		CreatedAt: time.Now().UTC(),
		AuthAMR:   token.FormatAMRForStorage(authCtx.AMR),
		AuthACR:   authCtx.ACR,
	}); err != nil {
		return token.Pair{}, err
	}
	return token.Pair{
		AccessToken:  access,
		RefreshToken: raw,
		TokenType:    "Bearer",
		ExpiresIn:    token.ExpiresInSeconds(accessExp),
	}, nil
}
