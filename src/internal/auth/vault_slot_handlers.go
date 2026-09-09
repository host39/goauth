package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/atb00ker/goauth/src/internal/e2ee"
	"github.com/atb00ker/goauth/src/internal/logging"
	"github.com/atb00ker/goauth/src/internal/repository"
	"github.com/atb00ker/goauth/src/internal/token"
	"github.com/google/uuid"
)

var (
	forbiddenVaultSecretKeys = map[string]struct{}{
		"phrase":                 {},
		"mnemonic":               {},
		"recovery_phrase":        {},
		"recovery_phrase_secret": {},
	}
	errVaultAlreadyInitialized = errors.New("vault already initialized")
)

type vaultSlotInput struct {
	SlotType     string  `json:"slot_type"`
	Salt         string  `json:"salt"`
	WrapBlob     string  `json:"wrap_blob"`
	CredentialID *string `json:"credential_id"`
	Label        string  `json:"label"`
	Password     string  `json:"password"`
}

type vaultInitializeRequest struct {
	Slots    []vaultSlotInput `json:"slots"`
	E2EEName *string          `json:"e2ee_name"`
}

type vaultSlotUpdateRequest struct {
	Password string `json:"password"`
	Salt     string `json:"salt"`
	WrapBlob string `json:"wrap_blob"`
}

type vaultSlotResponse struct {
	ID           string  `json:"id"`
	SlotType     string  `json:"slot_type"`
	Salt         string  `json:"salt"`
	WrapBlob     string  `json:"wrap_blob"`
	CredentialID *string `json:"credential_id"`
	Label        string  `json:"label"`
}

func vaultSlotsToResponse(slots []repository.E2EEVaultSlot) []vaultSlotResponse {
	out := make([]vaultSlotResponse, 0, len(slots))
	for _, slot := range slots {
		out = append(out, vaultSlotToResponse(slot))
	}
	return out
}

func vaultSlotToResponse(slot repository.E2EEVaultSlot) vaultSlotResponse {
	var credID *string
	if len(slot.CredentialID) > 0 {
		encoded := e2ee.EncodeCredentialID(slot.CredentialID)
		credID = &encoded
	}
	return vaultSlotResponse{
		ID:           slot.ID,
		SlotType:     slot.SlotType,
		Salt:         slot.Salt,
		WrapBlob:     slot.WrapBlob,
		CredentialID: credID,
		Label:        slot.Label,
	}
}

func decodeVaultJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
	if err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return err
	}
	for key := range raw {
		if _, forbidden := forbiddenVaultSecretKeys[key]; forbidden {
			return errors.New("plaintext recovery secrets must not be sent to the server")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (s *Server) validateVaultSlotInput(ctx context.Context, userID string, input vaultSlotInput, existing []repository.E2EEVaultSlot) (repository.E2EEVaultSlot, error) {
	slotType := strings.TrimSpace(input.SlotType)
	if !e2ee.ValidSlotType(slotType) {
		return repository.E2EEVaultSlot{}, e2ee.ErrInvalidSlotType
	}
	salt := strings.TrimSpace(input.Salt)
	wrapBlob := strings.TrimSpace(input.WrapBlob)
	if err := e2ee.ValidateSlotSalt(salt); err != nil {
		return repository.E2EEVaultSlot{}, err
	}
	if err := e2ee.ValidateSlotWrapBlob(wrapBlob); err != nil {
		return repository.E2EEVaultSlot{}, err
	}
	label := strings.TrimSpace(input.Label)
	if err := e2ee.ValidateSlotLabel(label); err != nil {
		return repository.E2EEVaultSlot{}, err
	}

	slot := repository.E2EEVaultSlot{
		UserID:   userID,
		SlotType: slotType,
		Salt:     salt,
		WrapBlob: wrapBlob,
		Label:    label,
	}

	switch slotType {
	case e2ee.SlotTypePassword:
		for _, existingSlot := range existing {
			if existingSlot.SlotType == e2ee.SlotTypePassword {
				return repository.E2EEVaultSlot{}, repository.ErrConflict
			}
		}
	case e2ee.SlotTypeRecoveryPhrase:
		count := 0
		for _, existingSlot := range existing {
			if existingSlot.SlotType == e2ee.SlotTypeRecoveryPhrase {
				count++
			}
		}
		if count >= e2ee.MaxRecoveryPhraseSlots {
			return repository.E2EEVaultSlot{}, repository.ErrConflict
		}
	case e2ee.SlotTypeWebAuthnPRF:
		if input.CredentialID == nil || strings.TrimSpace(*input.CredentialID) == "" {
			return repository.E2EEVaultSlot{}, errors.New("credential_id required for webauthn_prf slot")
		}
		credRaw, err := e2ee.DecodeCredentialID(*input.CredentialID)
		if err != nil {
			return repository.E2EEVaultSlot{}, err
		}
		if _, err := s.webauthnCreds.GetByCredentialID(ctx, userID, credRaw); err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return repository.E2EEVaultSlot{}, errors.New("credential not found")
			}
			return repository.E2EEVaultSlot{}, err
		}
		for _, existingSlot := range existing {
			if existingSlot.SlotType == e2ee.SlotTypeWebAuthnPRF &&
				string(existingSlot.CredentialID) == string(credRaw) {
				return repository.E2EEVaultSlot{}, repository.ErrConflict
			}
		}
		slot.CredentialID = credRaw
	default:
		return repository.E2EEVaultSlot{}, e2ee.ErrInvalidSlotType
	}
	return slot, nil
}

func (s *Server) verifyPasswordProof(user repository.User, password string) bool {
	if password == "" {
		return false
	}
	ok, err := token.CheckPassword(user.PasswordHash, password)
	return err == nil && ok
}

func (s *Server) userHasVaultPRFSlot(slots []repository.E2EEVaultSlot) bool {
	for _, slot := range slots {
		if slot.SlotType == e2ee.SlotTypeWebAuthnPRF {
			return true
		}
	}
	return false
}

func (s *Server) authorizeVaultSlotMutation(
	user repository.User,
	claims *token.Claims,
	targetType string,
	existing []repository.E2EEVaultSlot,
	password string,
	isInitialize bool,
) bool {
	if targetType == e2ee.SlotTypePassword {
		return s.verifyPasswordProof(user, password)
	}
	if !s.requireAAL2Silent(user, claims) {
		return false
	}
	if s.verifyPasswordProof(user, password) {
		return true
	}
	if isInitialize && targetType == e2ee.SlotTypeRecoveryPhrase {
		return true
	}
	if targetType == e2ee.SlotTypeRecoveryPhrase || targetType == e2ee.SlotTypeWebAuthnPRF {
		return s.userHasVaultPRFSlot(existing) || isInitialize
	}
	return false
}

func (s *Server) authorizeVaultSlotDelete(
	user repository.User,
	claims *token.Claims,
	existing []repository.E2EEVaultSlot,
	password string,
) bool {
	if s.verifyPasswordProof(user, password) {
		return true
	}
	if !s.requireAAL2Silent(user, claims) {
		return false
	}
	return s.userHasVaultPRFSlot(existing)
}

func (s *Server) handleVaultInitialize(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return
	}

	var req vaultInitializeRequest
	if err := decodeVaultJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, vaultDecodeError(err))
		return
	}
	if len(req.Slots) == 0 {
		writeError(w, http.StatusBadRequest, "at least one slot required")
		return
	}

	count, err := s.vaultSlots.CountByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "vault lookup failed", err, logging.UserID(user.ID))
		return
	}
	if count > 0 {
		writeError(w, http.StatusConflict, "vault already initialized")
		return
	}

	var nameBlob string
	if req.E2EEName != nil && strings.TrimSpace(*req.E2EEName) != "" {
		normalizeE2EEFields(req.E2EEName)
		if err := validateE2EENameBlob(*req.E2EEName); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		nameBlob = *req.E2EEName
	}

	existing := make([]repository.E2EEVaultSlot, 0, len(req.Slots))
	pending := make([]repository.E2EEVaultSlot, 0, len(req.Slots))
	for _, input := range req.Slots {
		if !s.authorizeVaultSlotMutation(user, claims, strings.TrimSpace(input.SlotType), existing, input.Password, true) {
			writeError(w, http.StatusUnauthorized, "vault slot authorization failed")
			return
		}
		slot, err := s.validateVaultSlotInput(r.Context(), user.ID, input, existing)
		if err != nil {
			if errors.Is(err, repository.ErrConflict) {
				writeError(w, http.StatusConflict, "duplicate slot")
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		slot.ID = uuid.NewString()
		pending = append(pending, slot)
		existing = append(existing, slot)
	}

	var created []repository.E2EEVaultSlot
	err = s.tx.WithinTx(r.Context(), func(ctx context.Context, repos repository.TxRepos) error {
		n, err := repos.VaultSlots.CountByUser(ctx, user.ID)
		if err != nil {
			return err
		}
		if n > 0 {
			return errVaultAlreadyInitialized
		}
		created = make([]repository.E2EEVaultSlot, 0, len(pending))
		for _, slot := range pending {
			createdSlot, err := repos.VaultSlots.Create(ctx, slot)
			if err != nil {
				return err
			}
			created = append(created, createdSlot)
		}
		if nameBlob != "" {
			return repos.Users.UpdateE2EEName(ctx, user.ID, nameBlob)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errVaultAlreadyInitialized) {
			writeError(w, http.StatusConflict, "vault already initialized")
			return
		}
		if errors.Is(err, repository.ErrConflict) {
			writeError(w, http.StatusConflict, "duplicate slot")
			return
		}
		s.writeInternalError(w, r, "vault create failed", err, logging.UserID(user.ID))
		return
	}

	writeSuccess(w, http.StatusCreated, map[string]any{"e2ee_slots": vaultSlotsToResponse(created)})
}

func (s *Server) handleVaultSlotCreate(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return
	}

	var input vaultSlotInput
	if err := decodeVaultJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, vaultDecodeError(err))
		return
	}

	existing, err := s.vaultSlots.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "vault lookup failed", err, logging.UserID(user.ID))
		return
	}
	if len(existing) == 0 {
		writeError(w, http.StatusConflict, "vault not initialized")
		return
	}
	if !s.authorizeVaultSlotMutation(user, claims, strings.TrimSpace(input.SlotType), existing, input.Password, false) {
		writeError(w, http.StatusUnauthorized, "vault slot authorization failed")
		return
	}

	slot, err := s.validateVaultSlotInput(r.Context(), user.ID, input, existing)
	if err != nil {
		if errors.Is(err, repository.ErrConflict) {
			writeError(w, http.StatusConflict, "duplicate slot")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	slot.ID = uuid.NewString()
	created, err := s.vaultSlots.Create(r.Context(), slot)
	if err != nil {
		if errors.Is(err, repository.ErrConflict) {
			writeError(w, http.StatusConflict, "duplicate slot")
			return
		}
		s.writeInternalError(w, r, "vault create failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusCreated, vaultSlotToResponse(created))
}

func (s *Server) handleVaultSlotUpdate(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return
	}
	slotID := r.PathValue("id")

	var input vaultSlotUpdateRequest
	if err := decodeVaultJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, vaultDecodeError(err))
		return
	}

	existing, err := s.vaultSlots.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "vault lookup failed", err, logging.UserID(user.ID))
		return
	}
	current, ok := findVaultSlot(existing, slotID)
	if !ok {
		writeError(w, http.StatusNotFound, "slot not found")
		return
	}
	if !s.authorizeVaultSlotMutation(user, claims, current.SlotType, existing, input.Password, false) {
		writeError(w, http.StatusUnauthorized, "vault slot authorization failed")
		return
	}

	salt := strings.TrimSpace(input.Salt)
	wrapBlob := strings.TrimSpace(input.WrapBlob)
	if err := e2ee.ValidateSlotSalt(salt); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := e2ee.ValidateSlotWrapBlob(wrapBlob); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.vaultSlots.UpdateWrap(r.Context(), user.ID, slotID, salt, wrapBlob, time.Now().UTC()); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "slot not found")
			return
		}
		s.writeInternalError(w, r, "vault update failed", err, logging.UserID(user.ID))
		return
	}
	current.Salt = salt
	current.WrapBlob = wrapBlob
	writeSuccess(w, http.StatusOK, vaultSlotToResponse(current))
}

func (s *Server) handleVaultSlotDelete(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserClaims(w, r)
	if !ok {
		return
	}
	slotID := r.PathValue("id")

	var req struct {
		Password string `json:"password"`
	}
	if r.ContentLength > 0 {
		if err := decodeVaultJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, vaultDecodeError(err))
			return
		}
	}

	existing, err := s.vaultSlots.ListByUser(r.Context(), user.ID)
	if err != nil {
		s.writeInternalError(w, r, "vault lookup failed", err, logging.UserID(user.ID))
		return
	}
	if len(existing) <= 1 {
		writeError(w, http.StatusConflict, "cannot delete last vault slot")
		return
	}
	if _, ok := findVaultSlot(existing, slotID); !ok {
		writeError(w, http.StatusNotFound, "slot not found")
		return
	}
	if !s.authorizeVaultSlotDelete(user, claims, existing, req.Password) {
		writeError(w, http.StatusUnauthorized, "vault slot authorization failed")
		return
	}
	if err := s.vaultSlots.Delete(r.Context(), user.ID, slotID); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "slot not found")
			return
		}
		s.writeInternalError(w, r, "vault delete failed", err, logging.UserID(user.ID))
		return
	}
	writeSuccess(w, http.StatusOK, nil)
}

func vaultDecodeError(err error) string {
	if err == nil {
		return "invalid json"
	}
	if strings.Contains(err.Error(), "plaintext recovery secrets") {
		return err.Error()
	}
	return "invalid json"
}

func findVaultSlot(slots []repository.E2EEVaultSlot, slotID string) (repository.E2EEVaultSlot, bool) {
	for _, slot := range slots {
		if slot.ID == slotID {
			return slot, true
		}
	}
	return repository.E2EEVaultSlot{}, false
}
