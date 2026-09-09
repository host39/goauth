package auth

import (
	"errors"
	"net/http"
	"time"

	"github.com/atb00ker/goauth/src/internal/limiter"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/srp"
	"github.com/atb00ker/goauth/src/internal/token"
)

type loginChallengeResponse struct {
	ChallengeID string    `json:"challenge_id"`
	ExpiresAt   time.Time `json:"expires_at"`
	SRPGroup    string    `json:"srp_group"`
}

type loginBeginRequest struct {
	ChallengeID  string `json:"challenge_id"`
	Username     string `json:"username"`
	ClientPublic string `json:"client_public"`
}

type loginBeginResponse struct {
	SRPSalt      string `json:"srp_salt"`
	ServerPublic string `json:"server_public"`
}

type loginFinishRequest struct {
	ChallengeID  string `json:"challenge_id"`
	ClientPublic string `json:"client_public"`
	ClientProof  string `json:"client_proof"`
}

type loginFinishAuthResponse struct {
	token.Pair
	ServerProof string `json:"server_proof,omitempty"`
}

func (s *Server) handleLoginChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	ch, err := s.loginChallenges.Create(r.Context(), s.cfg.LoginChallengeTTL)
	if err != nil {
		s.writeInternalError(w, r, "challenge create failed", err)
		return
	}
	writeSuccess(w, http.StatusOK, loginChallengeResponse{
		ChallengeID: ch.ID,
		ExpiresAt:   ch.ExpiresAt,
		SRPGroup:    srp.GroupName,
	})
}

func (s *Server) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req loginBeginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Username = repository.NormalizeUsername(req.Username)
	if req.ChallengeID == "" || req.Username == "" || req.ClientPublic == "" {
		writeError(w, http.StatusBadRequest, "challenge_id, username, and client_public required")
		return
	}
	if _, err := s.loginChallenges.Get(r.Context(), req.ChallengeID); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	salt := srp.DummySalt()
	verifier := srp.DummyVerifier()
	userID := ""
	if s.passwordLockout.IsLocked(req.Username) {
		s.runDummySRPBegin(req.ClientPublic)
		s.log(r).Warn("goauth.auth.login.lockout-password", logging.Username(req.Username))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	user, err := s.users.GetByUsername(r.Context(), req.Username)
	if err == nil {
		salt = user.SRPSalt
		verifier = user.SRPVerifier
		userID = user.ID
	} else if !errors.Is(err, repository.ErrNotFound) {
		s.writeInternalError(w, r, "lookup failed", err)
		return
	}

	session, serverPublic, err := srp.BeginServer(req.Username, salt, verifier, req.ClientPublic)
	if err != nil {
		if errors.Is(err, srp.ErrInvalidPublicValue) {
			writeError(w, http.StatusBadRequest, "invalid client_public")
			return
		}
		s.writeInternalError(w, r, "srp begin failed", err)
		return
	}

	if err := s.loginChallenges.BindBegin(r.Context(), req.ChallengeID, limiter.LoginChallengeBind{
		Username:     req.Username,
		UserID:       userID,
		SRPSalt:      salt,
		SRPVerifier:  verifier,
		ClientPublic: req.ClientPublic,
		ServerSecret: session.ServerSecretB64(),
		ServerPublic: session.ServerPublicB64(),
	}); err != nil {
		if errors.Is(err, limiter.ErrLoginChallengeNotFound) || errors.Is(err, limiter.ErrLoginChallengeConsumed) {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if errors.Is(err, limiter.ErrLoginChallengeUsernameMismatch) {
			writeError(w, http.StatusBadRequest, "challenge already bound to another username")
			return
		}
		s.writeInternalError(w, r, "challenge bind failed", err)
		return
	}

	writeSuccess(w, http.StatusOK, loginBeginResponse{
		SRPSalt:      salt,
		ServerPublic: serverPublic,
	})
}

func (s *Server) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}
	var req loginFinishRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.ChallengeID == "" || req.ClientPublic == "" || req.ClientProof == "" {
		writeError(w, http.StatusBadRequest, "challenge_id, client_public, and client_proof required")
		return
	}

	ch, err := s.loginChallenges.Get(r.Context(), req.ChallengeID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if ch.ClientPublic != req.ClientPublic {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if ch.Username == "" {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if s.passwordLockout.IsLocked(ch.Username) {
		s.runDummySRPFinish(ch, req.ClientPublic, req.ClientProof)
		s.log(r).Warn("goauth.auth.login.lockout-password", logging.Username(ch.Username))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	session, err := srp.RestoreServerSession(
		ch.Username, ch.SRPSalt, ch.SRPVerifier, ch.ServerSecret, ch.ServerPublic,
	)
	if err != nil {
		s.writeInternalError(w, r, "srp restore failed", err)
		return
	}
	serverProof, err := session.VerifyClientProof(req.ClientPublic, req.ClientProof)
	if err != nil {
		if errors.Is(err, srp.ErrInvalidProof) {
			s.passwordLockout.RecordFailure(ch.Username)
			s.log(r).Warn("goauth.auth.login.failed", logging.Username(ch.Username))
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		s.log(r).Warn("goauth.auth.login.failed", logging.Username(ch.Username))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if ch.UserID == "" {
		s.passwordLockout.RecordFailure(ch.Username)
		s.log(r).Warn("goauth.auth.login.failed", logging.Username(ch.Username))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	user, err := s.users.GetByID(r.Context(), ch.UserID)
	if err != nil {
		s.passwordLockout.RecordFailure(ch.Username)
		s.log(r).Warn("goauth.auth.login.failed", logging.Username(ch.Username))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	s.passwordLockout.Reset(ch.Username)

	if user.IsMFALocked() {
		s.log(r).Warn("goauth.auth.login.lockout-mfa", logging.UserID(user.ID))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if err := s.loginChallenges.Consume(r.Context(), req.ChallengeID); err != nil {
		s.log(r).Warn("goauth.auth.login.failed", logging.Username(ch.Username))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	mfaRequired := s.cfg.MFARequiredForRole(user.Role)
	if user.NeedsMFAChallenge(mfaRequired) {
		enrollment := mfaRequired && !user.MFAEnabled
		s.respondMFAChallenge(w, r, user, enrollment)
		return
	}

	pair, err := s.issuePair(r.Context(), s.tokensDB, user, token.PasswordOnlyAuth())
	if err != nil {
		s.writeInternalError(w, r, "token issue failed", err, logging.UserID(user.ID))
		return
	}
	s.log(r).Info("goauth.auth.login.succeeded", logging.UserID(user.ID), logging.Username(user.Username))
	writeSuccess(w, http.StatusOK, loginFinishAuthResponse{
		Pair:        pair,
		ServerProof: serverProof,
	})
}

func (s *Server) runDummySRPBegin(clientPublic string) {
	_, _, _ = srp.BeginServer("dummy", srp.DummySalt(), srp.DummyVerifier(), clientPublic)
}

func (s *Server) runDummySRPFinish(ch limiter.LoginChallengeState, clientPublic, clientProof string) {
	session, err := srp.RestoreServerSession(
		ch.Username, ch.SRPSalt, ch.SRPVerifier, ch.ServerSecret, ch.ServerPublic,
	)
	if err != nil {
		return
	}
	_, _ = session.VerifyClientProof(clientPublic, clientProof)
}
