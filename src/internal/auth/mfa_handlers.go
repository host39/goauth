package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/internal/limiter"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/mfa"
	"github.com/atb00ker/goauth/src/internal/recovery"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

const webAuthnSessionTTL = 5 * time.Minute

var (
	errWebAuthnNotConfigured   = errors.New("webauthn not configured")
	errWebAuthnInvalidSession  = errors.New("invalid webauthn session")
	errWebAuthnInvalidResponse = errors.New("invalid webauthn response")
	errWebAuthnAssertionFailed = errors.New("webauthn assertion failed")
)

type mfaRequiredResponse struct {
	Status    string   `json:"status"`
	MFAToken  string   `json:"mfa_token"`
	ExpiresIn int64    `json:"expires_in"`
	Methods   []string `json:"methods"`
}

type totpBeginResponse struct {
	URI string `json:"uri"`
}

type totpConfirmRequest struct {
	Code string `json:"code"`
}

type recoveryCodesResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

type mfaVerifyRequest struct {
	TOTP         string `json:"totp"`
	RecoveryCode string `json:"recovery_code"`
}

type mfaProofRequest struct {
	TOTP              string          `json:"totp"`
	RecoveryCode      string          `json:"recovery_code"`
	WebAuthnSessionID string          `json:"webauthn_session_id"`
	WebAuthnResponse  json.RawMessage `json:"webauthn_response"`
}

type mfaStepUpRequest struct {
	Password          string          `json:"password"`
	TOTP              string          `json:"totp"`
	RecoveryCode      string          `json:"recovery_code"`
	WebAuthnSessionID string          `json:"webauthn_session_id"`
	WebAuthnResponse  json.RawMessage `json:"webauthn_response"`
}

type webauthnSessionResponse struct {
	SessionID string          `json:"session_id"`
	Options   json.RawMessage `json:"options"`
}

type webauthnRegisterFinishRequest struct {
	SessionID         string          `json:"session_id"`
	Response          json.RawMessage `json:"response"`
	Name              string          `json:"name"`
	Password          string          `json:"password"`
	TOTP              string          `json:"totp"`
	RecoveryCode      string          `json:"recovery_code"`
	WebAuthnSessionID string          `json:"webauthn_session_id"`
	WebAuthnResponse  json.RawMessage `json:"webauthn_response"`
}

type webauthnLoginFinishRequest struct {
	SessionID string          `json:"session_id"`
	Response  json.RawMessage `json:"response"`
}

type webauthnCredentialResponse struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	user, ok := s.requireMFAToken(w, r)
	if !ok {
		return
	}
	if user.IsMFALocked() {
		s.log(r).Warn("goauth.auth.login.lockout-mfa", logging.UserID(user.ID))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	var req mfaVerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.TOTP = strings.TrimSpace(req.TOTP)
	req.RecoveryCode = strings.TrimSpace(req.RecoveryCode)

	var authCtx token.AuthContext
	switch {
	case req.TOTP != "":
		ok, err := s.verifyTOTP(r.Context(), user, req.TOTP)
		if err != nil || !ok {
			s.recordMFAFailure(r.Context(), user)
			s.log(r).Warn("goauth.auth.mfa.verify-failed", logging.UserID(user.ID))
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		authCtx = token.TOTPAuth()
	case req.RecoveryCode != "":
		ok, err := s.verifyRecoveryCode(r.Context(), user.ID, req.RecoveryCode)
		if err != nil || !ok {
			s.recordMFAFailure(r.Context(), user)
			s.log(r).Warn("goauth.auth.mfa.verify-failed", logging.UserID(user.ID))
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		authCtx = token.RecoveryCodeAuth()
	default:
		writeError(w, http.StatusBadRequest, "TOTP or recovery_code required")
		return
	}

	if err := s.users.ResetMFAFailures(r.Context(), user.ID); err != nil {
		s.writeInternalError(w, r, "mfa verify failed", err, logging.UserID(user.ID))
		return
	}
	if !s.consumeMFAChallenge(w, r) {
		return
	}

	pair, err := s.issuePair(r.Context(), s.tokensDB, user, authCtx)
	if err != nil {
		s.writeInternalError(w, r, "token issue failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, pair)
}

func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireBearerOrMFAToken(w, r)
	if !ok {
		return
	}
	if s.encryptor == nil {
		writeError(w, http.StatusBadRequest, "MFA_ENCRYPTION_KEY not configured")
		return
	}

	req, ok := s.decodeOptionalMFAVerify(w, r)
	if !ok {
		return
	}
	if !s.requireMFAStepUp(w, r, user, req) {
		return
	}

	unlock := s.lockTOTPBegin(user.ID)
	defer unlock()

	ctx := r.Context()
	user, err := s.users.GetByID(ctx, user.ID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	uri, ok, err := s.existingPendingTOTPURI(user)
	if err != nil {
		s.writeInternalError(w, r, "totp setup failed", err, logging.UserID(user.ID))
		return
	}
	if ok {
		writeSuccess(w, http.StatusOK, totpBeginResponse{URI: uri})
		return
	}

	secret, uri, err := mfa.GenerateTOTPSecret(user.Username)
	if err != nil {
		s.writeInternalError(w, r, "totp setup failed", err, logging.UserID(user.ID))
		return
	}
	ciphertext, nonce, err := s.encryptor.Encrypt([]byte(secret))
	if err != nil {
		s.writeInternalError(w, r, "totp setup failed", err, logging.UserID(user.ID))
		return
	}

	// Write pending only — never clear MFAEnabled or overwrite the live confirmed secret.
	if err := s.users.UpdateMFAState(ctx, user.ID, repository.MFAStatePatch{
		TOTPPendingCiphertext: &ciphertext,
		TOTPPendingNonce:      &nonce,
	}); err != nil {
		s.writeInternalError(w, r, "totp setup failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, totpBeginResponse{URI: uri})
}

func (s *Server) lockTOTPBegin(userID string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(userID))
	mu := &s.totpBeginLocks[h.Sum32()%uint32(len(s.totpBeginLocks))]
	mu.Lock()
	return mu.Unlock
}

func (s *Server) existingPendingTOTPURI(user repository.User) (uri string, ok bool, err error) {
	if user.TOTPPendingCiphertext == nil || user.TOTPPendingNonce == nil {
		return "", false, nil
	}
	secret, err := s.decryptPendingTOTPSecret(user)
	if err != nil {
		return "", false, err
	}
	uri, err = mfa.TOTPProvisioningURI(user.Username, secret)
	if err != nil {
		return "", false, err
	}
	return uri, true, nil
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireBearerOrMFAToken(w, r)
	if !ok {
		return
	}
	var req totpConfirmRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "code required")
		return
	}

	secret, err := s.decryptPendingTOTPSecret(user)
	if err != nil {
		writeError(w, http.StatusBadRequest, "TOTP not started")
		return
	}
	valid, step, err := mfa.ValidateTOTP(secret, req.Code, s.cfg.MFATOTPSkew)
	if err != nil || !valid {
		if user.HasTOTP() {
			if enrolledSecret, decryptErr := s.decryptTOTPSecret(user); decryptErr == nil {
				enrolledValid, _, validateErr := mfa.ValidateTOTP(enrolledSecret, req.Code, s.cfg.MFATOTPSkew)
				if validateErr == nil && enrolledValid {
					writeError(w, http.StatusUnauthorized, "code from previous authenticator")
					return
				}
			}
		}
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}

	now := time.Now().UTC()
	enabled := true
	err = s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		if err := repos.Users.UpdateMFAState(ctx, user.ID, repository.MFAStatePatch{
			MFAEnabled:         &enabled,
			TOTPConfirmedAt:    &now,
			PromoteTOTPPending: true,
		}); err != nil {
			return err
		}
		if err := repos.Users.SetTOTPLastStep(ctx, user.ID, step); err != nil {
			return err
		}
		if err := repos.Tokens.DeleteAllForUser(ctx, user.ID); err != nil {
			return err
		}
		return repos.Users.ResetMFAFailures(ctx, user.ID)
	})
	if err != nil {
		s.writeInternalError(w, r, "totp confirm failed", err, logging.UserID(user.ID))
		return
	}
	if !s.consumeMFAChallenge(w, r) {
		return
	}
	pair, err := s.issuePair(r.Context(), s.tokensDB, user, token.TOTPAuth())
	if err != nil {
		s.writeInternalError(w, r, "token issue failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, pair)
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var req mfaProofRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !s.requireMFAProof(w, r, user, req) {
		return
	}
	count, err := s.webauthnCreds.CountByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "totp disable failed", err, logging.UserID(user.ID))
		return
	}
	if count == 0 && s.cfg.MFARequiredForRole(user.Role) {
		writeError(w, http.StatusBadRequest, "cannot disable last mfa method")
		return
	}
	enabled := count > 0
	err = s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		if err := repos.Users.UpdateMFAState(ctx, user.ID, repository.MFAStatePatch{
			MFAEnabled: &enabled,
			ClearTOTP:  true,
		}); err != nil {
			return err
		}
		if err := clearRecoveryIfNoPrimaryMFA(ctx, repos.RecoveryCodes, user.ID, false, count); err != nil {
			return err
		}
		return repos.Tokens.DeleteAllForUser(ctx, user.ID)
	})
	if err != nil {
		s.writeInternalError(w, r, "totp disable failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireBearerOrMFAToken(w, r)
	if !ok {
		return
	}
	req, ok := s.decodeOptionalMFAVerify(w, r)
	if !ok {
		return
	}
	if !s.requireMFAStepUp(w, r, user, req) {
		return
	}
	s.respondWebAuthnBegin(w, r, user, true, "webauthn not enrolled", true, nil)
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireBearerOrMFAToken(w, r)
	if !ok {
		return
	}
	if s.webauthn == nil {
		writeError(w, http.StatusBadRequest, "webauthn not configured")
		return
	}
	var req webauthnRegisterFinishRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	wsession, session, stepUpSatisfied, err := s.loadWebAuthnSession(r.Context(), req.SessionID, user.ID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid session")
		return
	}
	defer func() { _ = s.webauthnSessions.DeleteByID(r.Context(), wsession.ID) }()

	if !stepUpSatisfied {
		if !s.requireMFAStepUp(w, r, user, mfaStepUpRequest{
			Password:          req.Password,
			TOTP:              req.TOTP,
			RecoveryCode:      req.RecoveryCode,
			WebAuthnSessionID: req.WebAuthnSessionID,
			WebAuthnResponse:  req.WebAuthnResponse,
		}) {
			return
		}
	}

	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(req.Response))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid webauthn response")
		return
	}
	creds, err := s.webauthnCreds.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "webauthn finish failed", err, logging.UserID(user.ID))
		return
	}
	wuser := newWebAuthnUser(user, creds)
	credential, err := s.webauthn.CreateCredential(wuser, session, parsed)
	if err != nil {
		s.log(r).Warn("goauth.auth.webauthn.register-failed", logging.UserID(user.ID), logging.Err(err))
		writeError(w, http.StatusUnauthorized, "webauthn verification failed")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	err = s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		if _, err := repos.WebAuthnCreds.Create(ctx, repository.WebAuthnCredential{
			ID:              uuid.NewString(),
			UserID:          user.ID,
			CredentialID:    credential.ID,
			PublicKey:       credential.PublicKey,
			AttestationType: credential.AttestationType,
			Transport:       formatTransport(credential.Transport),
			SignCount:       credential.Authenticator.SignCount,
			BackupEligible:  credential.Flags.BackupEligible,
			BackupState:     credential.Flags.BackupState,
			Name:            name,
			AAGUID:          credential.Authenticator.AAGUID,
			CreatedAt:       time.Now().UTC(),
		}); err != nil {
			return err
		}
		enabled := true
		if err := repos.Users.UpdateMFAState(ctx, user.ID, repository.MFAStatePatch{MFAEnabled: &enabled}); err != nil {
			return err
		}
		if err := repos.Tokens.DeleteAllForUser(ctx, user.ID); err != nil {
			return err
		}
		return repos.Users.ResetMFAFailures(ctx, user.ID)
	})
	if err != nil {
		s.writeInternalError(w, r, "webauthn finish failed", err, logging.UserID(user.ID))
		return
	}
	if !s.consumeMFAChallenge(w, r) {
		return
	}
	pair, err := s.issuePair(r.Context(), s.tokensDB, user, token.WebAuthnAuth())
	if err != nil {
		s.writeInternalError(w, r, "token issue failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, pair)
}

func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	user, ok := s.requireBearerOrMFAToken(w, r)
	if !ok {
		return
	}
	s.respondWebAuthnBegin(w, r, user, false, "webauthn not enrolled", false, nil)
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	user, ok := s.requireMFAToken(w, r)
	if !ok {
		return
	}
	if user.IsMFALocked() {
		s.log(r).Warn("goauth.auth.webauthn.lockout-mfa", logging.UserID(user.ID))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	var req webauthnLoginFinishRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	_, err := s.finishWebAuthnAssertion(r.Context(), user, req.SessionID, req.Response)
	switch {
	case errors.Is(err, errWebAuthnNotConfigured):
		writeError(w, http.StatusBadRequest, "webauthn not configured")
		return
	case errors.Is(err, errWebAuthnInvalidSession):
		writeError(w, http.StatusBadRequest, "invalid session")
		return
	case errors.Is(err, errWebAuthnInvalidResponse):
		writeError(w, http.StatusBadRequest, "invalid webauthn response")
		return
	case errors.Is(err, errWebAuthnAssertionFailed):
		s.log(r).Warn("goauth.auth.webauthn.login-failed", logging.UserID(user.ID), logging.Err(err))
		s.recordMFAFailure(r.Context(), user)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	case err != nil:
		s.writeInternalError(w, r, "webauthn finish failed", err, logging.UserID(user.ID))
		return
	}
	if err := s.users.ResetMFAFailures(r.Context(), user.ID); err != nil {
		s.writeInternalError(w, r, "webauthn finish failed", err, logging.UserID(user.ID))
		return
	}
	if !s.consumeMFAChallenge(w, r) {
		return
	}
	pair, err := s.issuePair(r.Context(), s.tokensDB, user, token.WebAuthnAuth())
	if err != nil {
		s.writeInternalError(w, r, "token issue failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, pair)
}

func (s *Server) handleWebAuthnListCredentials(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	creds, err := s.webauthnCreds.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "list credentials failed", err, logging.UserID(user.ID))
		return
	}
	out := make([]webauthnCredentialResponse, 0, len(creds))
	for _, c := range creds {
		out = append(out, webauthnCredentialResponse{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt})
	}
	writeSuccess(w, http.StatusOK, listEnvelope{Items: out, Total: len(out)})
}

func (s *Server) handleWebAuthnDeleteCredential(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var req mfaProofRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !s.requireMFAProof(w, r, user, req) {
		return
	}
	id := r.PathValue("id")
	cred, err := s.webauthnCreds.GetByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "credential not found")
			return
		}
		s.writeInternalError(w, r, "delete credential failed", err, logging.UserID(user.ID))
		return
	}
	if cred.UserID != user.ID {
		writeError(w, http.StatusNotFound, "credential not found")
		return
	}
	count, err := s.webauthnCreds.CountByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "delete credential failed", err, logging.UserID(user.ID))
		return
	}
	hasTOTP := user.HasTOTP()
	if count <= 1 && !hasTOTP && s.cfg.MFARequiredForRole(user.Role) {
		writeError(w, http.StatusBadRequest, "cannot delete last mfa method")
		return
	}
	_, vaultErr := s.vaultSlots.GetByCredentialID(r.Context(), user.ID, cred.CredentialID)
	if vaultErr != nil && !errors.Is(vaultErr, repository.ErrNotFound) {
		s.writeInternalError(w, r, "delete credential failed", vaultErr, logging.UserID(user.ID))
		return
	}
	deleteVaultSlot := vaultErr == nil
	if deleteVaultSlot {
		slotCount, err := s.vaultSlots.CountByUser(r.Context(), user.ID)
		if err != nil {
			s.writeInternalError(w, r, "delete credential failed", err, logging.UserID(user.ID))
			return
		}
		if slotCount <= 1 {
			writeError(w, http.StatusConflict, "credential is the only vault decryption key")
			return
		}
	}
	newCount := count - 1
	enabled := hasTOTP || newCount > 0
	err = s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		if deleteVaultSlot {
			if err := repos.VaultSlots.DeleteByCredentialID(ctx, user.ID, cred.CredentialID); err != nil {
				return err
			}
		}
		if err := repos.WebAuthnCreds.Delete(ctx, id); err != nil {
			return err
		}
		if err := repos.Users.UpdateMFAState(ctx, user.ID, repository.MFAStatePatch{MFAEnabled: &enabled}); err != nil {
			return err
		}
		if err := clearRecoveryIfNoPrimaryMFA(ctx, repos.RecoveryCodes, user.ID, hasTOTP, newCount); err != nil {
			return err
		}
		return repos.Tokens.DeleteAllForUser(ctx, user.ID)
	})
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "credential not found")
			return
		}
		s.writeInternalError(w, r, "delete credential failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleRecoveryGenerate(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !user.MFAEnabled {
		writeError(w, http.StatusBadRequest, "mfa not enabled")
		return
	}
	var req mfaProofRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !s.requireMFAProof(w, r, user, req) {
		return
	}
	var plain []string
	err := s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		var genErr error
		plain, genErr = generateRecoveryCodes(ctx, repos.RecoveryCodes, user.ID)
		if genErr != nil {
			return genErr
		}
		return repos.Tokens.DeleteAllForUser(ctx, user.ID)
	})
	if err != nil {
		s.writeInternalError(w, r, "recovery generate failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, recoveryCodesResponse{RecoveryCodes: plain})
}

func (s *Server) handleRecoveryClear(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var req mfaProofRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !s.requireMFAProof(w, r, user, req) {
		return
	}
	unused, err := s.recovery.CountUnusedByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "recovery clear failed", err, logging.UserID(user.ID))
		return
	}
	if unused == 0 {
		writeError(w, http.StatusBadRequest, "recovery codes not enrolled")
		return
	}
	if err := s.recovery.DeleteAllForUser(r.Context(), user.ID); err != nil {
		s.writeInternalError(w, r, "recovery clear failed", err, logging.UserID(user.ID))
		return
	}
	if err := s.tokensDB.DeleteAllForUser(r.Context(), user.ID); err != nil {
		s.writeInternalError(w, r, "recovery clear failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func generateRecoveryCodes(ctx context.Context, store repository.MFARecoveryCodeRepository, userID string) ([]string, error) {
	plain, hashes, err := mfa.GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := store.DeleteAllForUser(ctx, userID); err != nil {
		return nil, err
	}
	batch := make([]repository.MFARecoveryCode, 0, len(hashes))
	created := time.Now().UTC()
	for _, hash := range hashes {
		batch = append(batch, repository.MFARecoveryCode{
			ID:        uuid.NewString(),
			UserID:    userID,
			CodeHash:  hash,
			CreatedAt: created,
		})
	}
	if err := store.CreateBatch(ctx, batch); err != nil {
		return nil, err
	}
	return plain, nil
}

func (s *Server) storeWebAuthnSession(ctx context.Context, userID string, session *webauthn.SessionData, stepUpSatisfied bool) (string, error) {
	data, err := marshalCeremonyBlob(*session, stepUpSatisfied)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	now := time.Now().UTC()
	_, err = s.webauthnSessions.Create(ctx, repository.WebAuthnSession{
		ID:          id,
		UserID:      userID,
		SessionData: data,
		ExpiresAt:   now.Add(webAuthnSessionTTL),
		CreatedAt:   now,
	})
	return id, err
}

func (s *Server) respondWebAuthnBegin(w http.ResponseWriter, r *http.Request, user repository.User, register bool, emptyCredsMsg string, stepUpSatisfied bool, creds []repository.WebAuthnCredential) {
	if s.webauthn == nil {
		writeError(w, http.StatusBadRequest, "webauthn not configured")
		return
	}
	ctx := r.Context()
	if creds == nil {
		listed, err := s.webauthnCreds.ListByUser(ctx, user.ID)
		if err != nil {
			s.writeInternalError(w, r, "webauthn begin failed", err, logging.UserID(user.ID))
			return
		}
		creds = listed
	}
	if !register && len(creds) == 0 {
		writeError(w, http.StatusBadRequest, emptyCredsMsg)
		return
	}
	wuser := newWebAuthnUser(user, creds)
	var (
		optsJSON []byte
		session  *webauthn.SessionData
		err      error
	)
	if register {
		creation, regSession, regErr := s.webauthn.BeginRegistration(wuser)
		err = regErr
		session = regSession
		if err == nil {
			optsJSON, err = json.Marshal(creation)
		}
	} else {
		assertion, loginSession, loginErr := s.webauthn.BeginLogin(wuser)
		err = loginErr
		session = loginSession
		if err == nil {
			optsJSON, err = json.Marshal(assertion)
		}
	}
	if err != nil {
		s.writeInternalError(w, r, "webauthn begin failed", err, logging.UserID(user.ID))
		return
	}
	ceremonyStepUp := stepUpSatisfied && register
	sessionID, err := s.storeWebAuthnSession(ctx, user.ID, session, ceremonyStepUp)
	if err != nil {
		s.writeInternalError(w, r, "webauthn begin failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, webauthnSessionResponse{SessionID: sessionID, Options: optsJSON})
}

func (s *Server) loadWebAuthnSession(ctx context.Context, sessionID, userID string) (repository.WebAuthnSession, webauthn.SessionData, bool, error) {
	row, err := s.webauthnSessions.GetByID(ctx, sessionID)
	if err != nil {
		return repository.WebAuthnSession{}, webauthn.SessionData{}, false, err
	}
	if row.UserID != userID {
		return repository.WebAuthnSession{}, webauthn.SessionData{}, false, repository.ErrNotFound
	}
	if time.Now().UTC().After(row.ExpiresAt) {
		return repository.WebAuthnSession{}, webauthn.SessionData{}, false, repository.ErrNotFound
	}
	session, stepUpSatisfied, err := unmarshalCeremonyBlob(row.SessionData)
	if err != nil {
		return repository.WebAuthnSession{}, webauthn.SessionData{}, false, err
	}
	return row, session, stepUpSatisfied, nil
}

func (s *Server) decryptTOTPSecret(user repository.User) (string, error) {
	return s.decryptTOTPFields(user.TOTPSecretCiphertext, user.TOTPSecretNonce, "no totp secret")
}

func (s *Server) decryptPendingTOTPSecret(user repository.User) (string, error) {
	return s.decryptTOTPFields(user.TOTPPendingCiphertext, user.TOTPPendingNonce, "no pending totp secret")
}

func (s *Server) decryptTOTPFields(ciphertext, nonce *string, missingMsg string) (string, error) {
	if ciphertext == nil || nonce == nil || s.encryptor == nil {
		return "", errors.New(missingMsg)
	}
	plain, err := s.encryptor.Decrypt(*ciphertext, *nonce)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Server) verifyTOTP(ctx context.Context, user repository.User, code string) (bool, error) {
	secret, err := s.decryptTOTPSecret(user)
	if err != nil || !user.HasTOTP() {
		return false, err
	}
	valid, step, err := mfa.ValidateTOTP(secret, code, s.cfg.MFATOTPSkew)
	if err != nil || !valid {
		return false, err
	}
	if user.TOTPLastStep != nil && *user.TOTPLastStep == step {
		return false, nil
	}
	if err := s.users.SetTOTPLastStep(ctx, user.ID, step); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) verifyRecoveryCode(ctx context.Context, userID, code string) (bool, error) {
	hash := recovery.HashSecret(code)
	err := s.recovery.ConsumeByHash(ctx, userID, hash)
	if err != nil {
		return false, err
	}
	return true, nil
}

func clearRecoveryIfNoPrimaryMFA(ctx context.Context, store repository.MFARecoveryCodeRepository, userID string, hasTOTP bool, webauthnCount int) error {
	if hasTOTP || webauthnCount > 0 {
		return nil
	}
	unused, err := store.CountUnusedByUser(ctx, userID)
	if err != nil {
		return err
	}
	if unused == 0 {
		return nil
	}
	return store.DeleteAllForUser(ctx, userID)
}

func (s *Server) finishWebAuthnAssertion(ctx context.Context, user repository.User, sessionID string, response json.RawMessage) (*webauthn.Credential, error) {
	if s.webauthn == nil {
		return nil, errWebAuthnNotConfigured
	}
	wsession, session, _, err := s.loadWebAuthnSession(ctx, sessionID, user.ID)
	if err != nil {
		return nil, errWebAuthnInvalidSession
	}
	defer func() { _ = s.webauthnSessions.DeleteByID(ctx, wsession.ID) }()

	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(response))
	if err != nil {
		return nil, errWebAuthnInvalidResponse
	}
	creds, err := s.webauthnCreds.ListByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	wuser := newWebAuthnUser(user, creds)
	credential, err := s.webauthn.ValidateLogin(wuser, session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errWebAuthnAssertionFailed, err)
	}
	for _, c := range creds {
		if bytes.Equal(c.CredentialID, credential.ID) {
			if err := s.webauthnCreds.UpdateAuthenticatorState(
				ctx,
				c.ID,
				credential.Authenticator.SignCount,
				credential.Flags.BackupState,
			); err != nil {
				return nil, err
			}
			break
		}
	}
	return credential, nil
}

func (s *Server) verifyWebAuthnAssertion(r *http.Request, user repository.User, sessionID string, response json.RawMessage) bool {
	_, err := s.finishWebAuthnAssertion(r.Context(), user, sessionID, response)
	if err != nil {
		if !errors.Is(err, errWebAuthnNotConfigured) && !errors.Is(err, errWebAuthnInvalidSession) && !errors.Is(err, errWebAuthnInvalidResponse) {
			s.log(r).Warn("goauth.auth.webauthn.verify-failed", logging.UserID(user.ID), logging.Err(err))
		}
		return false
	}
	return true
}

// requireMFAProof validates MFA proof and writes 400/401 as appropriate.
func (s *Server) requireMFAProof(w http.ResponseWriter, r *http.Request, user repository.User, req mfaProofRequest) bool {
	ok, badRequest := s.verifyMFAProof(r, user, req)
	if badRequest != "" {
		writeError(w, http.StatusBadRequest, badRequest)
		return false
	}
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return false
	}
	return true
}

// decodeOptionalMFAVerify decodes an MFA step-up body, treating a missing body as empty.
func (s *Server) decodeOptionalMFAVerify(w http.ResponseWriter, r *http.Request) (mfaStepUpRequest, bool) {
	var req mfaStepUpRequest
	if r.Body == nil {
		return req, true
	}
	if err := decodeJSON(w, r, &req); err != nil {
		if errors.Is(err, io.EOF) {
			return req, true
		}
		writeError(w, http.StatusBadRequest, "invalid json")
		return req, false
	}
	return req, true
}

// requireMFAStepUp requires MFA proof when MFA is enabled. When MFA is off, access-token
// sessions must supply the password; MFA challenge tokens skip password (already proven).
func (s *Server) requireMFAStepUp(w http.ResponseWriter, r *http.Request, user repository.User, req mfaStepUpRequest) bool {
	if user.MFAEnabled {
		return s.requireMFAProof(w, r, user, mfaProofRequest{
			TOTP:              req.TOTP,
			RecoveryCode:      req.RecoveryCode,
			WebAuthnSessionID: req.WebAuthnSessionID,
			WebAuthnResponse:  req.WebAuthnResponse,
		})
	}
	if _, err := s.mfaBearerClaims(r); err == nil {
		return true
	}
	return s.verifyPassword(w, r, user, req.Password)
}

func (s *Server) verifyMFAProof(r *http.Request, user repository.User, req mfaProofRequest) (ok bool, badRequest string) {
	ctx := r.Context()
	req.TOTP = strings.TrimSpace(req.TOTP)
	req.RecoveryCode = strings.TrimSpace(req.RecoveryCode)
	req.WebAuthnSessionID = strings.TrimSpace(req.WebAuthnSessionID)
	switch {
	case req.TOTP != "":
		ok, _ := s.verifyTOTP(ctx, user, req.TOTP)
		return ok, ""
	case req.RecoveryCode != "":
		ok, _ := s.verifyRecoveryCode(ctx, user.ID, req.RecoveryCode)
		return ok, ""
	case req.WebAuthnSessionID != "" && len(req.WebAuthnResponse) > 0:
		if s.webauthn == nil {
			return false, "webauthn not configured"
		}
		return s.verifyWebAuthnAssertion(r, user, req.WebAuthnSessionID, req.WebAuthnResponse), ""
	default:
		return false, ""
	}
}

func (s *Server) recordMFAFailure(ctx context.Context, user repository.User) {
	lockout := mfa.Lockout{MaxFailures: s.cfg.MFAMaxFailures, LockoutTTL: s.cfg.MFALockoutTTL}
	count, locked := lockout.RecordFailure(user.MFAFailedCount)
	if err := s.users.IncrementMFAFailures(ctx, user.ID, count, locked); err != nil {
		s.logger.Error("goauth.auth.mfa.increment-failed", logging.UserID(user.ID), logging.Err(err))
	}
}

func (s *Server) loadEnrolledFactors(ctx context.Context, user repository.User) (methods []string, recoveryEnabled bool, err error) {
	methods = make([]string, 0, 2)
	if user.HasTOTP() {
		methods = append(methods, "totp")
	}
	count, err := s.webauthnCreds.CountByUser(ctx, user.ID)
	if err != nil {
		return nil, false, err
	}
	if count > 0 {
		methods = append(methods, "webauthn")
	}
	unused, err := s.recovery.CountUnusedByUser(ctx, user.ID)
	if err != nil {
		return nil, false, err
	}
	return methods, unused > 0, nil
}

func (s *Server) mfaMethodsForUser(ctx context.Context, user repository.User) ([]string, error) {
	methods, recoveryEnabled, err := s.loadEnrolledFactors(ctx, user)
	if err != nil {
		return nil, err
	}
	if recoveryEnabled {
		methods = append(methods, "recovery")
	}
	if len(methods) == 0 {
		methods = append(methods, "totp", "webauthn")
	}
	return methods, nil
}

func (s *Server) respondMFAChallenge(w http.ResponseWriter, r *http.Request, user repository.User, enrollment bool) {
	mfaToken, exp, err := s.tokens.IssueMFAToken(user.ID)
	if err != nil {
		s.writeInternalError(w, r, "mfa challenge failed", err, logging.UserID(user.ID))
		return
	}
	methods, err := s.mfaMethodsForUser(r.Context(), user)
	if err != nil {
		s.writeInternalError(w, r, "mfa challenge failed", err, logging.UserID(user.ID))
		return
	}
	status := "mfa_required"
	if enrollment {
		status = "mfa_enrollment_required"
	}
	writeSuccess(w, http.StatusOK, mfaRequiredResponse{
		Status:    status,
		MFAToken:  mfaToken,
		ExpiresIn: token.ExpiresInSeconds(exp),
		Methods:   methods,
	})
	s.log(r).Info("goauth.auth.mfa.issued", logging.UserID(user.ID))
}

func (s *Server) requireMFAToken(w http.ResponseWriter, r *http.Request) (repository.User, bool) {
	claims, err := s.mfaBearerClaims(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return repository.User{}, false
	}
	if s.mfaTokens.IsConsumed(r.Context(), claims.ID) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return repository.User{}, false
	}
	user, err := s.users.GetByID(r.Context(), claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return repository.User{}, false
	}
	return user, true
}

func (s *Server) requireBearerOrMFAToken(w http.ResponseWriter, r *http.Request) (repository.User, bool) {
	tokenStr, err := extractBearerToken(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return repository.User{}, false
	}
	if claims, err := s.tokens.ParseAccess(tokenStr); err == nil {
		user, err := s.users.GetByID(r.Context(), claims.Subject)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return repository.User{}, false
		}
		return user, true
	}
	if claims, err := s.tokens.ParseMFAToken(tokenStr); err == nil {
		if s.mfaTokens.IsConsumed(r.Context(), claims.ID) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return repository.User{}, false
		}
		user, err := s.users.GetByID(r.Context(), claims.Subject)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return repository.User{}, false
		}
		return user, true
	}
	writeError(w, http.StatusUnauthorized, "unauthorized")
	return repository.User{}, false
}

// consumeMFAChallenge burns the MFA challenge JTI after a successful verify/enroll finish.
// Access-token requests are a no-op. Returns false if the response was already written.
func (s *Server) consumeMFAChallenge(w http.ResponseWriter, r *http.Request) bool {
	claims, err := s.mfaBearerClaims(r)
	if err != nil {
		return true
	}
	exp := time.Now().UTC().Add(s.cfg.MFATokenTTL)
	if claims.ExpiresAt != nil {
		exp = claims.ExpiresAt.Time
	}
	if err := s.mfaTokens.Consume(r.Context(), claims.ID, exp); err != nil {
		if errors.Is(err, limiter.ErrAlreadyConsumed) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return false
		}
		s.writeInternalError(w, r, "mfa token consume failed", err, logging.UserID(claims.Subject))
		return false
	}
	return true
}

func (s *Server) mfaBearerClaims(r *http.Request) (*token.MFATokenClaims, error) {
	tokenStr, err := extractBearerToken(r)
	if err != nil {
		return nil, err
	}
	return s.tokens.ParseMFAToken(tokenStr)
}
