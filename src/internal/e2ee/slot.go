package e2ee

import (
	"encoding/base64"
	"errors"
	"strings"
)

const (
	SlotTypePassword       = "password"
	SlotTypeRecoveryPhrase = "recovery_phrase"
	SlotTypeWebAuthnPRF    = "webauthn_prf"

	MaxVaultSaltLen        = 64
	MaxVaultNonceLen       = 64
	MaxVaultWrapBlobLen    = 600
	MaxVaultWrapCtLen      = 512
	MaxVaultSlotLabel      = 128
	MaxRecoveryPhraseSlots = 10
)

var (
	ErrInvalidSlotType   = errors.New("invalid slot type")
	ErrInvalidSlotSalt   = errors.New("invalid slot salt")
	ErrInvalidSlotWrap   = errors.New("invalid slot wrap")
	ErrInvalidCredential = errors.New("invalid credential id")
	ErrInvalidSlotLabel  = errors.New("invalid slot label")
)

func ValidSlotType(slotType string) bool {
	switch slotType {
	case SlotTypePassword, SlotTypeRecoveryPhrase, SlotTypeWebAuthnPRF:
		return true
	default:
		return false
	}
}

func ValidateSlotSalt(salt string) error {
	salt = strings.TrimSpace(salt)
	if salt == "" {
		return ErrInvalidSlotSalt
	}
	if len(salt) > MaxVaultSaltLen {
		return ErrInvalidSlotSalt
	}
	return nil
}

func ValidateSlotWrapBlob(blob string) error {
	blob = strings.TrimSpace(blob)
	if blob == "" {
		return ErrInvalidSlotWrap
	}
	if len(blob) > MaxVaultWrapBlobLen {
		return ErrInvalidSlotWrap
	}
	nonce, ct, err := UnpackBlob(blob)
	if err != nil {
		return ErrInvalidSlotWrap
	}
	if len(nonce) > MaxVaultNonceLen || len(ct) > MaxVaultWrapCtLen {
		return ErrInvalidSlotWrap
	}
	return nil
}

func ValidateSlotLabel(label string) error {
	if len(label) > MaxVaultSlotLabel {
		return ErrInvalidSlotLabel
	}
	return nil
}

func DecodeCredentialID(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, ErrInvalidCredential
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, ErrInvalidCredential
	}
	if len(raw) == 0 {
		return nil, ErrInvalidCredential
	}
	return raw, nil
}

func EncodeCredentialID(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}
