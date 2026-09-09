package auth

import (
	"errors"
	"strings"

	"github.com/atb00ker/goauth/src/internal/e2ee"
)

const (
	maxE2EENameBlobLen = 2100
	maxE2EENonceLen    = 64
	maxE2EENameCtLen   = 2048
)

func normalizeE2EEFields(name *string) {
	if name != nil {
		trimmed := strings.TrimSpace(*name)
		*name = trimmed
	}
}

func validateE2EENameBlob(blob string) error {
	if blob == "" {
		return errors.New("e2ee_name required")
	}
	if len(blob) > maxE2EENameBlobLen {
		return errors.New("e2ee_name too long")
	}
	nonce, ct, err := e2ee.UnpackBlob(blob)
	if err != nil {
		return errors.New("e2ee_name invalid")
	}
	if len(nonce) > maxE2EENonceLen {
		return errors.New("e2ee_name nonce too long")
	}
	if len(ct) > maxE2EENameCtLen {
		return errors.New("e2ee_name ciphertext too long")
	}
	return nil
}
