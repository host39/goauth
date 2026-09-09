package auth

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/atb00ker/goauth/src/internal/username"
	"github.com/google/uuid"
)

type registerRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type patchUserRequest struct {
	Role     string `json:"role"`
	Username string `json:"username"`
}

type userResponse struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	CreatedAt  time.Time `json:"created_at"`
	MFAEnabled bool      `json:"mfa_enabled"`
}

const userListLimit = 100

func toUserResponse(u repository.User) userResponse {
	return userResponse{
		ID:         u.ID,
		Username:   u.Username,
		Role:       u.Role,
		CreatedAt:  u.CreatedAt,
		MFAEnabled: u.MFAEnabled,
	}
}

func parseUserListParams(r *http.Request) (repository.UserListParams, error) {
	q := r.URL.Query()

	limit := userListLimit
	if raw := strings.TrimSpace(q.Get("pagination.limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			return repository.UserListParams{}, errors.New("invalid pagination.limit")
		}
		if parsed > userListLimit {
			parsed = userListLimit
		}
		limit = parsed
	}

	offset := 0
	if raw := strings.TrimSpace(q.Get("pagination.offset")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return repository.UserListParams{}, errors.New("invalid pagination.offset")
		}
		offset = parsed
	}

	params := repository.UserListParams{
		Pagination: repository.Pagination{
			Limit:  limit,
			Offset: offset,
		},
	}

	if raw := strings.TrimSpace(q.Get("filters.mfa_enabled")); raw != "" {
		switch raw {
		case "true":
			enabled := true
			params.Filters.MFAEnabled = &enabled
		case "false":
			enabled := false
			params.Filters.MFAEnabled = &enabled
		default:
			return repository.UserListParams{}, errors.New("invalid filters.mfa_enabled")
		}
	}

	if raw := strings.TrimSpace(q.Get("search")); raw != "" {
		params.Search = repository.NormalizeUsername(raw)
	}

	if raw := strings.TrimSpace(q.Get("filters.role")); raw != "" {
		if !repository.ValidRole(raw) {
			return repository.UserListParams{}, errors.New("invalid filters.role")
		}
		params.Filters.Role = raw
	}

	return params, nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := s.requireAdminAAL2(w, r, repository.RoleAdministrator)
	if !ok {
		return
	}

	var req registerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Username = repository.NormalizeUsername(req.Username)
	req.Role = strings.TrimSpace(req.Role)
	if req.Role == "" {
		req.Role = repository.RoleUser
	}
	if err := validateRegister(req.Username, req.Password, s.cfg.AppEnv); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !repository.ValidRole(req.Role) {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}

	creds, err := token.PrepareUserCredentials(req.Password)
	if err != nil {
		s.writeInternalError(w, r, "hash error", err)
		return
	}

	user, err := s.users.Create(r.Context(), repository.User{
		ID:           uuid.NewString(),
		Username:     req.Username,
		PasswordHash: creds.PasswordHash,
		SRPSalt:      creds.SRPSalt,
		SRPVerifier:  creds.SRPVerifier,
		Role:         req.Role,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, repository.ErrConflict) {
			writeError(w, http.StatusConflict, "username taken")
			return
		}
		s.writeInternalError(w, r, "create user failed", err)
		return
	}

	s.log(r).Info("goauth.auth.admin.user-created", logging.UserID(actor.ID), logging.Username(user.Username))
	writeSuccess(w, http.StatusCreated, toUserResponse(user))
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireAdminAAL2(w, r, repository.RoleAdministrator, repository.RoleManager); !ok {
		return
	}
	params, err := parseUserListParams(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	result, err := s.users.List(r.Context(), params)
	if err != nil {
		s.writeInternalError(w, r, "list users failed", err)
		return
	}
	out := make([]userResponse, 0, len(result.Users))
	for _, u := range result.Users {
		out = append(out, toUserResponse(u))
	}
	writeSuccess(w, http.StatusOK, listEnvelope{Items: out, Total: result.Total})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := s.requireAdminAAL2(w, r, repository.RoleAdministrator)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "user id required")
		return
	}
	if id == actor.ID {
		writeError(w, http.StatusBadRequest, "cannot delete yourself")
		return
	}

	if err := s.users.Delete(r.Context(), id); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		s.writeInternalError(w, r, "delete failed", err, logging.UserID(id))
		return
	}
	s.log(r).Info("goauth.auth.admin.user-deleted", logging.UserID(actor.ID))
	writeSuccess(w, http.StatusOK, nil)
}

func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := s.requireAdminAAL2(w, r, repository.RoleAdministrator)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "user id required")
		return
	}

	var req patchUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Role = strings.TrimSpace(req.Role)
	req.Username = repository.NormalizeUsername(req.Username)
	if req.Role == "" && req.Username == "" {
		writeError(w, http.StatusBadRequest, "role or username required")
		return
	}
	if req.Role != "" && !repository.ValidRole(req.Role) {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}
	if req.Username != "" {
		if err := username.Validate(req.Username); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if id == actor.ID && req.Role != "" && req.Role != actor.Role {
		writeError(w, http.StatusBadRequest, "cannot change your own role")
		return
	}

	target, err := s.users.GetByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		s.writeInternalError(w, r, "lookup failed", err, logging.UserID(id))
		return
	}

	changed := false
	if req.Username != "" && req.Username != target.Username {
		if err := s.users.UpdateUsername(r.Context(), id, req.Username); err != nil {
			if errors.Is(err, repository.ErrConflict) {
				writeError(w, http.StatusConflict, "username taken")
				return
			}
			if errors.Is(err, repository.ErrNotFound) {
				writeError(w, http.StatusNotFound, "user not found")
				return
			}
			s.writeInternalError(w, r, "update failed", err, logging.UserID(id))
			return
		}
		target.Username = req.Username
		changed = true
	}

	if req.Role != "" && req.Role != target.Role {
		if err := s.users.UpdateRole(r.Context(), id, req.Role); err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				writeError(w, http.StatusNotFound, "user not found")
				return
			}
			s.writeInternalError(w, r, "update failed", err, logging.UserID(id))
			return
		}
		target.Role = req.Role
		changed = true
		s.log(r).Info("goauth.auth.admin.role-changed", logging.UserID(actor.ID))
	}

	if changed {
		if err := s.tokensDB.DeleteAllForUser(r.Context(), id); err != nil {
			s.writeInternalError(w, r, "update failed", err, logging.UserID(id))
			return
		}
	}

	writeSuccess(w, http.StatusOK, toUserResponse(target))
}
