package srp

import (
	"encoding/base64"
	"fmt"
	"math/big"
)

func encodeInt(n *big.Int) string {
	if n == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(pad(n))
}

func decodeInt(s string) (*big.Int, error) {
	if s == "" {
		return nil, fmt.Errorf("empty integer encoding")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode integer: %w", err)
	}
	n := new(big.Int).SetBytes(raw)
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("integer must be positive")
	}
	return n, nil
}

func encodeBytes(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeBytes(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty byte encoding")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode bytes: %w", err)
	}
	return raw, nil
}
