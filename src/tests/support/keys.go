package support

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
)

// WriteKeyPair writes a fresh Ed25519 PKCS#8 private key and PKIX public key
// PEM pair under dir.
func WriteKeyPair(dir string) (privatePath, publicPath string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	privatePath = filepath.Join(dir, "ed25519_private.pem")
	publicPath = filepath.Join(dir, "ed25519_public.pem")
	if err := writePrivateKey(privatePath, priv); err != nil {
		return "", "", err
	}
	if err := writePublicKey(publicPath, pub); err != nil {
		return "", "", err
	}
	return privatePath, publicPath, nil
}

func writePrivateKey(path string, key ed25519.PrivateKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
}

func writePublicKey(path string, key ed25519.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o644)
}
