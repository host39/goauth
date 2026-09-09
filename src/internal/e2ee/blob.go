package e2ee

import (
	"errors"
	"strings"
)

const blobSeparator = "."

var (
	ErrEmptyBlob   = errors.New("e2ee blob empty")
	ErrInvalidBlob = errors.New("e2ee blob invalid")
)

// PackBlob joins nonce and ciphertext into a single stored blob.
func PackBlob(nonce, ciphertext string) string {
	return nonce + blobSeparator + ciphertext
}

// UnpackBlob splits a packed blob into nonce and ciphertext.
func UnpackBlob(blob string) (nonce, ciphertext string, err error) {
	blob = strings.TrimSpace(blob)
	if blob == "" {
		return "", "", ErrEmptyBlob
	}
	nonce, ciphertext, ok := strings.Cut(blob, blobSeparator)
	if !ok || nonce == "" || ciphertext == "" {
		return "", "", ErrInvalidBlob
	}
	return nonce, ciphertext, nil
}
