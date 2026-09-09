package auth_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/atb00ker/goauth/src/internal/auth"
	"github.com/atb00ker/goauth/src/internal/e2ee"
	"github.com/atb00ker/goauth/src/internal/token"
)

func TestVaultInitializePasswordSlot(t *testing.T) {
	env := setup(t)
	user := seedUser(t, env.users, "vaultuser", "password123", "user")
	pair := login(t, env.h, "vaultuser", "password123")

	body := map[string]any{
		"slots": []map[string]any{
			{
				"slot_type": e2ee.SlotTypePassword,
				"salt":      "AQIDBAUGBwgJCgsMDQ4PEA",
				"wrap_blob": "abc.def",
				"password":  "password123",
			},
		},
	}
	code, respBody := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/initialize"), body, bearer(pair))
	if code != http.StatusCreated {
		t.Fatalf("initialize status = %d body=%s", code, respBody)
	}

	me := vaultMe(t, env, pair)
	if !me.E2EEVaultInitialized {
		t.Fatal("expected vault initialized")
	}
	if len(me.E2EESlots) != 1 {
		t.Fatalf("expected 1 slot, got %d", len(me.E2EESlots))
	}
	if me.E2EESlots[0].SlotType != e2ee.SlotTypePassword {
		t.Fatalf("unexpected slot type %s", me.E2EESlots[0].SlotType)
	}
	_ = user
}

func TestVaultInitializeRejectsPlaintextPhrase(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "phraseuser", "password123", "user")
	pair := login(t, env.h, "phraseuser", "password123")

	body := map[string]any{
		"phrase": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		"slots": []map[string]any{
			{
				"slot_type": e2ee.SlotTypeRecoveryPhrase,
				"salt":      "AQIDBAUGBwgJCgsMDQ4PEA",
				"wrap_blob": "abc.def",
			},
		},
	}
	code, respBody := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/initialize"), body, bearer(pair))
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d body=%s", code, respBody)
	}
	if !strings.Contains(string(respBody), "plaintext recovery secrets") {
		t.Fatalf("expected phrase rejection, body=%s", respBody)
	}
}

func TestVaultDeleteLastSlotRejected(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "lastslot", "password123", "user")
	pair := login(t, env.h, "lastslot", "password123")

	initBody := map[string]any{
		"slots": []map[string]any{
			{
				"slot_type": e2ee.SlotTypePassword,
				"salt":      "AQIDBAUGBwgJCgsMDQ4PEA",
				"wrap_blob": "abc.def",
				"password":  "password123",
			},
		},
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/initialize"), initBody, bearer(pair))
	if code != http.StatusCreated {
		t.Fatalf("initialize status = %d body=%s", code, body)
	}
	me := vaultMe(t, env, pair)
	slotID := me.E2EESlots[0].ID

	delCode, delBody := doJSON(t, env.h, http.MethodDelete, auth.APIPath("/me/vault/slots/"+slotID), map[string]any{
		"password": "password123",
	}, bearer(pair))
	if delCode != http.StatusConflict {
		t.Fatalf("expected 409, got %d body=%s", delCode, delBody)
	}
}

func TestVaultAddSecondRecoveryPhraseSlot(t *testing.T) {
	env := setup(t)
	seedUser(t, env.users, "twophrases", "password123", "user")
	pair := login(t, env.h, "twophrases", "password123")

	initBody := map[string]any{
		"slots": []map[string]any{
			{
				"slot_type": e2ee.SlotTypePassword,
				"salt":      "AQIDBAUGBwgJCgsMDQ4PEA",
				"wrap_blob": "abc.def",
				"password":  "password123",
			},
			{
				"slot_type": e2ee.SlotTypeRecoveryPhrase,
				"salt":      "BQIDBAUGBwgJCgsMDQ4PEB",
				"wrap_blob": "ghi.jkl",
				"password":  "password123",
			},
		},
	}
	code, body := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/initialize"), initBody, bearer(pair))
	if code != http.StatusCreated {
		t.Fatalf("initialize status = %d body=%s", code, body)
	}

	addCode, addBody := doJSON(t, env.h, http.MethodPost, auth.APIPath("/me/vault/slots"), map[string]any{
		"slot_type": e2ee.SlotTypeRecoveryPhrase,
		"salt":      "CQIDBAUGBwgJCgsMDQ4PEC",
		"wrap_blob": "mno.pqr",
		"label":     "Backup copy",
		"password":  "password123",
	}, bearer(pair))
	if addCode != http.StatusCreated {
		t.Fatalf("add phrase slot status = %d body=%s", addCode, addBody)
	}

	me := vaultMe(t, env, pair)
	phraseCount := 0
	for _, slot := range me.E2EESlots {
		if slot.SlotType == e2ee.SlotTypeRecoveryPhrase {
			phraseCount++
		}
	}
	if phraseCount != 2 {
		t.Fatalf("expected 2 recovery phrase slots, got %d", phraseCount)
	}
}

type vaultMePayload struct {
	E2EEVaultInitialized bool `json:"e2ee_vault_initialized"`
	E2EESlots            []struct {
		ID       string `json:"id"`
		SlotType string `json:"slot_type"`
	} `json:"e2ee_slots"`
}

func vaultMe(t *testing.T, env testEnv, pair token.Pair) vaultMePayload {
	t.Helper()
	code, body := doJSON(t, env.h, http.MethodGet, auth.APIPath("/me"), nil, bearer(pair))
	if code != http.StatusOK {
		t.Fatalf("GET /me status = %d body=%s", code, body)
	}
	var envelope struct {
		Data vaultMePayload `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	return envelope.Data
}
