package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/internal/username"
)

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type patchMeRequest struct {
	Username string  `json:"username"`
	Password string  `json:"password"`
	E2EEName *string `json:"e2ee_name"`
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if !s.rateLimitAuth(w, r) {
		return
	}

	var req refreshRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		writeError(w, http.StatusBadRequest, "refresh_token required")
		return
	}

	hash := token.HashRefresh(req.RefreshToken)
	var (
		pair        token.Pair
		expired     bool
		invalid     bool
		reuseUserID string
	)
	err := s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		stored, err := repos.Tokens.ConsumeRefresh(ctx, hash)
		if err != nil {
			switch {
			case errors.Is(err, repository.ErrNotFound):
				invalid = true
				return nil
			case errors.Is(err, repository.ErrRefreshExpired):
				expired = true
				return nil
			case errors.Is(err, repository.ErrRefreshReuse):
				reuseUserID = stored.UserID
				_ = repos.Tokens.DeleteAllForUser(ctx, stored.UserID)
				invalid = true
				return nil
			default:
				return err
			}
		}

		user, err := repos.Users.GetByID(ctx, stored.UserID)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				invalid = true
				return nil
			}
			return err
		}

		authCtx := token.AuthContext{
			AMR: token.ParseAMRFromStorage(stored.AuthAMR),
			ACR: stored.AuthACR,
		}
		if err := authCtx.Validate(); err != nil {
			invalid = true
			return nil
		}
		pair, err = s.issuePair(ctx, repos.Tokens, user, authCtx)
		return err
	})
	if err != nil {
		s.writeInternalError(w, r, "token issue failed", err)
		return
	}
	if invalid {
		if reuseUserID != "" {
			s.log(r).Warn("goauth.auth.refresh.reused", logging.UserID(reuseUserID))
		}
		writeError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	if expired {
		writeError(w, http.StatusUnauthorized, "refresh token expired")
		return
	}
	writeSuccess(w, http.StatusOK, pair)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		writeError(w, http.StatusBadRequest, "refresh_token required")
		return
	}

	hash := token.HashRefresh(req.RefreshToken)
	err := s.tokensDB.DeleteByHash(r.Context(), hash)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		s.writeInternalError(w, r, "logout failed", err)
		return
	}
	s.log(r).Info("goauth.auth.session.logout-succeeded")
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return
	}
	if !s.requireAAL2(w, r, user, claims) {
		return
	}

	var req changePasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "current_password and new_password required")
		return
	}
	if err := s.validatePassword(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if !s.verifyPassword(w, r, user, req.CurrentPassword) {
		return
	}

	creds, err := token.PrepareUserCredentials(req.NewPassword)
	if err != nil {
		s.writeInternalError(w, r, "hash error", err, logging.UserID(user.ID))
		return
	}

	authCtx := token.AuthContext{AMR: claims.AMR, ACR: claims.ACR}

	var pair token.Pair
	err = s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		if err := repos.Users.UpdateCredentials(ctx, user.ID, creds.PasswordHash, creds.SRPSalt, creds.SRPVerifier); err != nil {
			return err
		}
		if err := repos.Tokens.DeleteAllForUser(ctx, user.ID); err != nil {
			return err
		}
		user.PasswordHash = creds.PasswordHash
		user.SRPSalt = creds.SRPSalt
		user.SRPVerifier = creds.SRPVerifier
		pair, err = s.issuePair(ctx, repos.Tokens, user, authCtx)
		return err
	})
	if err != nil {
		s.writeInternalError(w, r, "password change failed", err, logging.UserID(user.ID))
		return
	}
	s.log(r).Info("goauth.auth.password.succeeded", logging.UserID(user.ID))
	writeSuccess(w, http.StatusOK, pair)
}

func (s *Server) handlePatchMe(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return
	}

	var req patchMeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	req.Username = repository.NormalizeUsername(req.Username)
	changeUsername := req.Username != ""
	setName := req.E2EEName != nil && strings.TrimSpace(*req.E2EEName) != ""

	if !changeUsername && !setName {
		writeError(w, http.StatusBadRequest, "no fields to update")
		return
	}

	if changeUsername {
		if !s.requireAAL2(w, r, user, claims) {
			return
		}
	}

	if setName {
		normalizeE2EEFields(req.E2EEName)
		if err := validateE2EENameBlob(*req.E2EEName); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		slotCount, err := s.vaultSlots.CountByUser(r.Context(), user.ID)
		if err != nil {
			s.writeInternalError(w, r, "profile lookup failed", err, logging.UserID(user.ID))
			return
		}
		if !repository.HasE2EEVault(slotCount) {
			writeError(w, http.StatusConflict, "vault not initialized")
			return
		}
	}

	if changeUsername {
		if req.Password == "" {
			writeError(w, http.StatusBadRequest, "password required")
			return
		}
		if !s.verifyPassword(w, r, user, req.Password) {
			return
		}
		if err := username.Validate(req.Username); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Username == user.Username {
			writeError(w, http.StatusBadRequest, "username unchanged")
			return
		}
	}

	var pair token.Pair
	err := s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		if setName {
			if err := repos.Users.UpdateE2EEName(ctx, user.ID, *req.E2EEName); err != nil {
				return err
			}
		}
		if !changeUsername {
			return nil
		}
		if err := repos.Users.UpdateUsername(ctx, user.ID, req.Username); err != nil {
			return err
		}
		if err := repos.Tokens.DeleteAllForUser(ctx, user.ID); err != nil {
			return err
		}
		user.Username = req.Username
		var issueErr error
		pair, issueErr = s.issuePair(ctx, repos.Tokens, user, token.AuthContext{AMR: claims.AMR, ACR: claims.ACR})
		return issueErr
	})
	if err != nil {
		if errors.Is(err, repository.ErrConflict) {
			writeError(w, http.StatusConflict, "username taken")
			return
		}
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		s.writeInternalError(w, r, "update failed", err, logging.UserID(user.ID))
		return
	}
	if !changeUsername {
		writeSuccess(w, http.StatusOK, nil)
		return
	}
	writeSuccess(w, http.StatusOK, pair)
}
