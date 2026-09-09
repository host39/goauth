package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/internal/e2ee"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/mailer"
	"github.com/atb00ker/goauth/src/internal/recovery"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/google/uuid"
)

const recoveryGenericOK = "if an account exists and recovery email is configured, instructions have been sent"

type recoveryEmailRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type recoveryEmailClearRequest struct {
	Password string `json:"password"`
}

type recoveryUsernameEmailRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

type recoveryTokenRequest struct {
	Token string `json:"token"`
}

type recoveryPasswordCompleteRequest struct {
	Token             string          `json:"token"`
	NewPassword       string          `json:"new_password"`
	TOTP              string          `json:"totp"`
	RecoveryCode      string          `json:"recovery_code"`
	WebAuthnSessionID string          `json:"webauthn_session_id"`
	WebAuthnResponse  json.RawMessage `json:"webauthn_response"`
}

type recoveryAdvancedCompleteRequest struct {
	Token             string          `json:"token"`
	NewPassword       string          `json:"new_password"`
	PasswordSlot      *vaultSlotInput `json:"password_slot"`
	WebAuthnSessionID string          `json:"webauthn_session_id"`
	WebAuthnResponse  json.RawMessage `json:"webauthn_response"`
}

type recoveryAdvancedContextResponse struct {
	E2EEVaultInitialized bool                `json:"e2ee_vault_initialized"`
	E2EESlots            []vaultSlotResponse `json:"e2ee_slots"`
	VaultRecoveryMethods []string            `json:"vault_recovery_methods"`
}

func (s *Server) handleRecoveryEmailSet(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}

	var req recoveryEmailRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if err := recovery.ValidateEmail(req.Email); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.verifyPassword(w, r, user, req.Password) {
		return
	}

	normalized := strings.ToLower(req.Email)
	hash, err := token.HashPassword(normalized)
	if err != nil {
		s.writeInternalError(w, r, "recovery email update failed", err, logging.UserID(user.ID))
		return
	}
	now := time.Now().UTC()
	if err := s.users.UpdateRecoveryEmail(r.Context(), user.ID, hash, now); err != nil {
		s.writeInternalError(w, r, "recovery email update failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleRecoveryEmailClear(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}

	var req recoveryEmailClearRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !s.verifyPassword(w, r, user, req.Password) {
		return
	}

	if err := s.users.ClearRecoveryEmail(r.Context(), user.ID); err != nil {
		s.writeInternalError(w, r, "recovery email clear failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleRecoveryPasswordBegin(w http.ResponseWriter, r *http.Request) {
	s.beginRecoveryByEmail(w, r, true, s.startPasswordReset, nil)
}

func (s *Server) handleRecoveryAdvancedBegin(w http.ResponseWriter, r *http.Request) {
	s.beginRecoveryByEmail(w, r, false, s.startAdvancedRecovery, func(ctx context.Context, user repository.User) (bool, error) {
		return s.vaultSlots.HasVaultRecoverySlot(ctx, user.ID)
	})
}

func (s *Server) beginRecoveryByEmail(
	w http.ResponseWriter,
	r *http.Request,
	requireMFAEnabled bool,
	start func(context.Context, repository.User, string) error,
	extraEligible func(context.Context, repository.User) (bool, error),
) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req recoveryUsernameEmailRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Username = repository.NormalizeUsername(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if req.Username == "" || req.Email == "" {
		writeError(w, http.StatusBadRequest, "username and email required")
		return
	}

	user, err := s.users.GetByUsername(r.Context(), req.Username)
	eligible := err == nil && user.HasRecoveryEmail()
	if requireMFAEnabled {
		eligible = eligible && user.MFAEnabled
	}
	if eligible {
		match, checkErr := token.CheckPassword(*user.RecoveryEmailHash, req.Email)
		if checkErr == nil && match {
			canStart := true
			if extraEligible != nil {
				ok, gateErr := extraEligible(r.Context(), user)
				if gateErr != nil {
					s.log(r).Error("goauth.auth.recovery.begin-failed", logging.UserID(user.ID), logging.Err(gateErr))
					canStart = false
				} else {
					canStart = ok
				}
			}
			if canStart {
				if startErr := start(r.Context(), user, req.Email); startErr != nil {
					s.log(r).Error("goauth.auth.recovery.begin-failed", logging.UserID(user.ID), logging.Err(startErr))
				}
			} else {
				token.RunDummyPasswordCheck("recovery-placeholder")
			}
		} else {
			token.RunDummyPasswordCheck("recovery-placeholder")
		}
	} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
		s.writeInternalError(w, r, "recovery begin failed", err)
		return
	} else {
		token.RunDummyPasswordCheck("recovery-placeholder")
	}

	writeSuccess(w, http.StatusOK, map[string]string{"message": recoveryGenericOK})
}

func (s *Server) handleRecoveryPasswordComplete(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req recoveryPasswordCompleteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	if req.Token == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "token and new_password required")
		return
	}
	if err := s.validatePassword(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, challenge, err := s.userForRecoveryToken(r.Context(), req.Token, recovery.KindPasswordReset)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}
	if user.IsMFALocked() {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	mfaOK := false
	switch {
	case strings.TrimSpace(req.TOTP) != "" || strings.TrimSpace(req.RecoveryCode) != "":
		ok, badRequest := s.verifyMFAProof(r, user, mfaProofRequest{
			TOTP:         strings.TrimSpace(req.TOTP),
			RecoveryCode: strings.TrimSpace(req.RecoveryCode),
		})
		if badRequest != "" {
			writeError(w, http.StatusBadRequest, badRequest)
			return
		}
		mfaOK = ok
	case req.WebAuthnSessionID != "" && len(req.WebAuthnResponse) > 0:
		if s.webauthn == nil {
			writeError(w, http.StatusBadRequest, "webauthn not configured")
			return
		}
		mfaOK = s.verifyWebAuthnAssertion(r, user, req.WebAuthnSessionID, req.WebAuthnResponse)
	default:
		writeError(w, http.StatusBadRequest, "mfa proof required")
		return
	}
	if !mfaOK {
		s.recordMFAFailure(r.Context(), user)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	creds, err := token.PrepareUserCredentials(req.NewPassword)
	if err != nil {
		s.writeInternalError(w, r, "password update failed", err, logging.UserID(user.ID))
		return
	}
	if err := s.completePasswordRecovery(r.Context(), user, challenge.ID, creds); err != nil {
		s.writeInternalError(w, r, "password update failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleRecoveryPasswordWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req recoveryTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "token required")
		return
	}
	user, _, err := s.userForRecoveryToken(r.Context(), req.Token, recovery.KindPasswordReset)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}
	if s.webauthn == nil {
		writeError(w, http.StatusBadRequest, "webauthn not configured")
		return
	}
	s.respondWebAuthnBegin(w, r, user, false, "webauthn not available", false, nil)
}

func (s *Server) handleRecoveryAdvancedContext(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req recoveryTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "token required")
		return
	}
	user, _, err := s.userForRecoveryToken(r.Context(), req.Token, recovery.KindAdvanced)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}
	slots, err := s.vaultSlots.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "recovery context failed", err)
		return
	}
	writeSuccess(w, http.StatusOK, recoveryAdvancedContextResponse{
		E2EEVaultInitialized: repository.HasE2EEVault(len(slots)),
		E2EESlots:            vaultSlotsToResponse(slots),
		VaultRecoveryMethods: vaultRecoveryMethods(slots),
	})
}

func (s *Server) handleRecoveryAdvancedWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req recoveryTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "token required")
		return
	}
	user, _, err := s.userForRecoveryToken(r.Context(), req.Token, recovery.KindAdvanced)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}
	if s.webauthn == nil {
		writeError(w, http.StatusBadRequest, "webauthn not configured")
		return
	}
	slots, err := s.vaultSlots.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "recovery webauthn begin failed", err, logging.UserID(user.ID))
		return
	}
	allCreds, err := s.webauthnCreds.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "recovery webauthn begin failed", err, logging.UserID(user.ID))
		return
	}
	prfCreds := filterCredentialsForVaultPRF(allCreds, slots)
	s.respondWebAuthnBegin(w, r, user, false, "no vault passkey available", false, prfCreds)
}

func (s *Server) handleRecoveryAdvancedComplete(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req recoveryAdvancedCompleteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	if req.Token == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "token and new_password required")
		return
	}
	if err := s.validatePassword(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, challenge, err := s.userForRecoveryToken(r.Context(), req.Token, recovery.KindAdvanced)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}

	slots, err := s.vaultSlots.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "recovery complete failed", err, logging.UserID(user.ID))
		return
	}
	vaultInitialized := repository.HasE2EEVault(len(slots))

	var passwordSalt, passwordWrap string
	if vaultInitialized {
		salt, wrap, slotErr := validateRecoveryPasswordSlot(req.PasswordSlot)
		if slotErr != nil {
			writeError(w, http.StatusBadRequest, slotErr.Error())
			return
		}
		passwordSalt, passwordWrap = salt, wrap
	}

	if req.WebAuthnSessionID != "" && len(req.WebAuthnResponse) > 0 {
		if s.webauthn == nil {
			writeError(w, http.StatusBadRequest, "webauthn not configured")
			return
		}
		if !s.verifyAdvancedRecoveryWebAuthn(r.Context(), user, slots, req.WebAuthnSessionID, req.WebAuthnResponse) {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
	}

	creds, err := token.PrepareUserCredentials(req.NewPassword)
	if err != nil {
		s.writeInternalError(w, r, "recovery complete failed", err, logging.UserID(user.ID))
		return
	}
	if err := s.completeAdvancedRecovery(r.Context(), user, challenge.ID, creds, slots, passwordSalt, passwordWrap, vaultInitialized); err != nil {
		s.writeInternalError(w, r, "recovery complete failed", err, logging.UserID(user.ID))
		return
	}

	if s.cfg.MFARequiredForRole(user.Role) {
		user, err = s.users.GetByID(r.Context(), user.ID)
		if err != nil {
			s.writeInternalError(w, r, "recovery complete failed", err, logging.UserID(challenge.UserID))
			return
		}
		s.respondMFAChallenge(w, r, user, true)
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) userForRecoveryToken(ctx context.Context, tokenPlain, kind string) (repository.User, repository.RecoveryChallenge, error) {
	tokenPlain = strings.TrimSpace(tokenPlain)
	challenge, err := s.challenges.FindActiveByKindAndSecretHash(ctx, kind, recovery.HashSecret(tokenPlain))
	if err != nil {
		return repository.User{}, repository.RecoveryChallenge{}, err
	}
	user, err := s.users.GetByID(ctx, challenge.UserID)
	if err != nil {
		return repository.User{}, repository.RecoveryChallenge{}, err
	}
	return user, challenge, nil
}

func (s *Server) verifyPassword(w http.ResponseWriter, r *http.Request, user repository.User, password string) bool {
	if password == "" {
		writeError(w, http.StatusBadRequest, "password required")
		return false
	}
	if !s.verifyPasswordProof(user, password) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return false
	}
	return true
}

func (s *Server) startPasswordReset(ctx context.Context, user repository.User, to string) error {
	return s.startRecoveryChallenge(ctx, user, to, recoveryChallengeSpec{
		Kind:     recovery.KindPasswordReset,
		TTL:      s.cfg.RecoveryPasswordTokenTTL,
		Generate: recovery.GenerateToken,
		Send:     s.sendPasswordResetEmail,
	})
}

func (s *Server) startAdvancedRecovery(ctx context.Context, user repository.User, to string) error {
	return s.startRecoveryChallenge(ctx, user, to, recoveryChallengeSpec{
		Kind:     recovery.KindAdvanced,
		TTL:      s.cfg.RecoveryAdvancedTokenTTL,
		Generate: recovery.GenerateToken,
		Send:     s.sendAdvancedRecoveryEmail,
	})
}

type recoveryChallengeSpec struct {
	Kind     string
	TTL      time.Duration
	Generate func() (plain string, err error)
	Send     func(ctx context.Context, userID, to, plain string) error
}

func (s *Server) startRecoveryChallenge(ctx context.Context, user repository.User, to string, spec recoveryChallengeSpec) error {
	plain, err := spec.Generate()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	err = s.tx.WithinTx(ctx, func(ctx context.Context, repos repository.TxRepos) error {
		if err := repos.Challenges.InvalidateActiveByUserAndKind(ctx, user.ID, spec.Kind); err != nil {
			return err
		}
		_, err := repos.Challenges.Create(ctx, repository.RecoveryChallenge{
			ID:         uuid.NewString(),
			UserID:     user.ID,
			Kind:       spec.Kind,
			SecretHash: recovery.HashSecret(plain),
			ExpiresAt:  now.Add(spec.TTL),
			CreatedAt:  now,
		})
		return err
	})
	if err != nil {
		return err
	}
	return spec.Send(ctx, user.ID, to, plain)
}

func (s *Server) completePasswordRecovery(ctx context.Context, user repository.User, challengeID string, creds token.UserCredentials) error {
	return s.finalizeRecovery(ctx, user, challengeID, creds, false, nil, "", "", false)
}

func (s *Server) completeAdvancedRecovery(
	ctx context.Context,
	user repository.User,
	challengeID string,
	creds token.UserCredentials,
	existingSlots []repository.E2EEVaultSlot,
	passwordSalt, passwordWrap string,
	vaultInitialized bool,
) error {
	return s.finalizeRecovery(ctx, user, challengeID, creds, true, existingSlots, passwordSalt, passwordWrap, vaultInitialized)
}

func (s *Server) finalizeRecovery(
	ctx context.Context,
	user repository.User,
	challengeID string,
	creds token.UserCredentials,
	clearMFA bool,
	existingSlots []repository.E2EEVaultSlot,
	passwordSalt, passwordWrap string,
	upsertPasswordSlot bool,
) error {
	return s.tx.WithinTx(ctx, func(ctx context.Context, repos repository.TxRepos) error {
		if clearMFA {
			if err := clearAllMFA(ctx, repos, user.ID); err != nil {
				return err
			}
		}
		if err := repos.Users.UpdateCredentials(ctx, user.ID, creds.PasswordHash, creds.SRPSalt, creds.SRPVerifier); err != nil {
			return err
		}
		if upsertPasswordSlot {
			if err := upsertRecoveryPasswordSlot(ctx, repos, user.ID, passwordSalt, passwordWrap, existingSlots); err != nil {
				return err
			}
		}
		if err := repos.Tokens.DeleteAllForUser(ctx, user.ID); err != nil {
			return err
		}
		if err := repos.Users.ResetMFAFailures(ctx, user.ID); err != nil {
			return err
		}
		return repos.Challenges.MarkUsed(ctx, challengeID, time.Now().UTC())
	})
}

func clearAllMFA(ctx context.Context, repos repository.TxRepos, userID string) error {
	disabled := false
	if err := repos.Users.UpdateMFAState(ctx, userID, repository.MFAStatePatch{
		MFAEnabled: &disabled,
		ClearTOTP:  true,
	}); err != nil {
		return err
	}
	if err := repos.WebAuthnCreds.DeleteAllForUser(ctx, userID); err != nil {
		return err
	}
	return repos.RecoveryCodes.DeleteAllForUser(ctx, userID)
}

func upsertRecoveryPasswordSlot(
	ctx context.Context,
	repos repository.TxRepos,
	userID, salt, wrapBlob string,
	existing []repository.E2EEVaultSlot,
) error {
	for _, slot := range existing {
		if slot.SlotType == e2ee.SlotTypePassword {
			return repos.VaultSlots.UpdateWrap(ctx, userID, slot.ID, salt, wrapBlob, time.Now().UTC())
		}
	}
	now := time.Now().UTC()
	_, err := repos.VaultSlots.Create(ctx, repository.E2EEVaultSlot{
		ID:        uuid.NewString(),
		UserID:    userID,
		SlotType:  e2ee.SlotTypePassword,
		Salt:      salt,
		WrapBlob:  wrapBlob,
		Label:     "",
		CreatedAt: now,
		UpdatedAt: now,
	})
	return err
}

func validateRecoveryPasswordSlot(input *vaultSlotInput) (salt, wrapBlob string, err error) {
	if input == nil {
		return "", "", errors.New("password_slot required")
	}
	salt = strings.TrimSpace(input.Salt)
	wrapBlob = strings.TrimSpace(input.WrapBlob)
	if err := e2ee.ValidateSlotSalt(salt); err != nil {
		return "", "", err
	}
	if err := e2ee.ValidateSlotWrapBlob(wrapBlob); err != nil {
		return "", "", err
	}
	return salt, wrapBlob, nil
}

func vaultRecoveryMethods(slots []repository.E2EEVaultSlot) []string {
	var methods []string
	hasPhrase := false
	hasPRF := false
	for _, slot := range slots {
		switch slot.SlotType {
		case e2ee.SlotTypeRecoveryPhrase:
			hasPhrase = true
		case e2ee.SlotTypeWebAuthnPRF:
			hasPRF = true
		}
	}
	if hasPhrase {
		methods = append(methods, e2ee.SlotTypeRecoveryPhrase)
	}
	if hasPRF {
		methods = append(methods, e2ee.SlotTypeWebAuthnPRF)
	}
	return methods
}

func filterCredentialsForVaultPRF(all []repository.WebAuthnCredential, slots []repository.E2EEVaultSlot) []repository.WebAuthnCredential {
	prfIDs := make(map[string]struct{})
	for _, slot := range slots {
		if slot.SlotType == e2ee.SlotTypeWebAuthnPRF && len(slot.CredentialID) > 0 {
			prfIDs[string(slot.CredentialID)] = struct{}{}
		}
	}
	filtered := make([]repository.WebAuthnCredential, 0, len(all))
	for _, cred := range all {
		if _, ok := prfIDs[string(cred.CredentialID)]; ok {
			filtered = append(filtered, cred)
		}
	}
	return filtered
}

func (s *Server) verifyAdvancedRecoveryWebAuthn(
	ctx context.Context,
	user repository.User,
	slots []repository.E2EEVaultSlot,
	sessionID string,
	response json.RawMessage,
) bool {
	credential, err := s.finishWebAuthnAssertion(ctx, user, sessionID, response)
	if err != nil {
		return false
	}
	for _, slot := range slots {
		if slot.SlotType == e2ee.SlotTypeWebAuthnPRF && bytes.Equal(slot.CredentialID, credential.ID) {
			return true
		}
	}
	return false
}

func (s *Server) sendPasswordResetEmail(ctx context.Context, userID string, to, tokenPlain string) error {
	link := s.recoveryResetLink(tokenPlain)
	body := fmt.Sprintf("A password reset was requested for your account.\n\nUse this link or token to reset your password (requires MFA):\n%s\n\nToken:\n%s\n\nIf you did not request this, ignore this email.\n", link, tokenPlain)
	return s.sendRecoveryEmail(ctx, &userID, "password_reset", to, "Password reset request", body)
}

func (s *Server) sendAdvancedRecoveryEmail(ctx context.Context, userID string, to, tokenPlain string) error {
	link := s.recoveryAdvancedLink(tokenPlain)
	body := fmt.Sprintf("Advanced account recovery was requested for your account.\n\nUse this link or token to complete recovery:\n%s\n\nToken:\n%s\n\nIf you did not request this, ignore this email.\n", link, tokenPlain)
	return s.sendRecoveryEmail(ctx, &userID, "advanced_recovery", to, "Advanced recovery request", body)
}

func (s *Server) sendRecoveryEmail(ctx context.Context, userID *string, template, to, subject, body string) error {
	if s.recoveryMail == nil || !s.recoveryMail.Enabled() {
		return mailer.ErrDisabled
	}
	err := s.recoveryMail.Send(ctx, mailer.Message{
		To:      []string{to},
		Subject: subject,
		Body:    body,
	})
	if err != nil {
		attrs := []any{slog.String("template", template), logging.Err(err)}
		if userID != nil {
			attrs = append(attrs, logging.UserID(*userID))
		}
		s.logger.Error("goauth.auth.recovery.send-failed", attrs...)
	}
	return err
}

func (s *Server) recoveryResetLink(tokenPlain string) string {
	return s.recoveryLink("/recovery/password#token=", tokenPlain)
}

func (s *Server) recoveryAdvancedLink(tokenPlain string) string {
	return s.recoveryLink("/recovery/advanced#token=", tokenPlain)
}

func (s *Server) recoveryLink(pathFragment, tokenPlain string) string {
	if s.cfg.RecoveryAppBaseURL == "" {
		return tokenPlain
	}
	return s.cfg.RecoveryAppBaseURL + pathFragment + tokenPlain
}
