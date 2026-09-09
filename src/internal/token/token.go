package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Manager issues and verifies access JWTs and opaque refresh tokens.
type Manager struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	kid        string
	issuer     string
	audience   string
	accessTTL  time.Duration
	refreshTTL time.Duration
	mfaTTL     time.Duration
	jwks       []byte
}

// Claims are access-token JWT claims.
type Claims struct {
	Role string   `json:"role"`
	AMR  []string `json:"amr"`
	ACR  string   `json:"acr"`
	jwt.RegisteredClaims
}

// MFATokenClaims are short-lived pre-MFA challenge JWT claims.
type MFATokenClaims struct {
	Purpose string `json:"purpose"`
	jwt.RegisteredClaims
}

// Pair is an access + refresh token response payload.
type Pair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// NewManager loads an existing Ed25519 keypair from PEM files and returns a Manager.
// Both key files must already exist; they are not created by the application.
func NewManager(privatePath, publicPath, issuer, audience string, accessTTL, refreshTTL, mfaTTL time.Duration) (*Manager, error) {
	priv, pub, err := loadKeys(privatePath, publicPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	kid := base64.RawURLEncoding.EncodeToString(sum[:8])
	jwks, err := marshalJWKS(pub, kid)
	if err != nil {
		return nil, err
	}
	return &Manager{
		privateKey: priv,
		publicKey:  pub,
		kid:        kid,
		issuer:     issuer,
		audience:   audience,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		mfaTTL:     mfaTTL,
		jwks:       jwks,
	}, nil
}

func loadKeys(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	privPEM, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, nil, fmt.Errorf("read private key %s: %w", privatePath, err)
	}
	pubPEM, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read public key %s: %w", publicPath, err)
	}
	priv, err := parsePrivateKey(privPEM)
	if err != nil {
		return nil, nil, err
	}
	pub, err := parsePublicKey(pubPEM)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func parsePrivateKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not Ed25519")
	}
	return priv, nil
}

func parsePublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid public key PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return pub, nil
}

func marshalJWKS(pub ed25519.PublicKey, kid string) ([]byte, error) {
	x := base64.RawURLEncoding.EncodeToString(pub)
	doc := map[string]any{
		"keys": []map[string]string{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": kid,
				"x":   x,
			},
		},
	}
	return json.Marshal(doc)
}

// IssueAccess creates a signed access JWT for the user.
func (m *Manager) IssueAccess(userID, role string, auth AuthContext) (string, time.Time, error) {
	if err := auth.Validate(); err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(m.accessTTL)
	claims := Claims{
		Role: role,
		AMR:  auth.AMR,
		ACR:  auth.ACR,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			Issuer:    m.issuer,
			Audience:  jwt.ClaimStrings{m.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			ID:        uuid.NewString(),
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	t.Header["kid"] = m.kid
	signed, err := t.SignedString(m.privateKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, exp, nil
}

// IssueMFAToken creates a short-lived pre-MFA challenge JWT.
func (m *Manager) IssueMFAToken(userID string) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(m.mfaTTL)
	claims := MFATokenClaims{
		Purpose: "mfa",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			Issuer:    m.issuer,
			Audience:  jwt.ClaimStrings{m.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			ID:        uuid.NewString(),
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	t.Header["kid"] = m.kid
	signed, err := t.SignedString(m.privateKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, exp, nil
}

// ParseAccess verifies an access JWT and returns claims.
func (m *Manager) ParseAccess(tokenStr string) (*Claims, error) {
	tok, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodEdDSA {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return m.publicKey, nil
	}, jwt.WithIssuer(m.issuer), jwt.WithAudience(m.audience))
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*Claims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid token")
	}
	if claims.Role == "" {
		return nil, errors.New("invalid token")
	}
	if err := (AuthContext{AMR: claims.AMR, ACR: claims.ACR}).Validate(); err != nil {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

// ParseMFAToken verifies a pre-MFA challenge JWT.
func (m *Manager) ParseMFAToken(tokenStr string) (*MFATokenClaims, error) {
	tok, err := jwt.ParseWithClaims(tokenStr, &MFATokenClaims{}, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodEdDSA {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return m.publicKey, nil
	}, jwt.WithIssuer(m.issuer), jwt.WithAudience(m.audience))
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*MFATokenClaims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid token")
	}
	if claims.Purpose != "mfa" {
		return nil, errors.New("invalid token purpose")
	}
	return claims, nil
}

// NewRefreshToken creates a new opaque refresh token and its hash metadata.
func (m *Manager) NewRefreshToken() (raw string, hash string, expiresAt time.Time, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", time.Time{}, err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	hash = HashRefresh(raw)
	expiresAt = time.Now().UTC().Add(m.refreshTTL)
	return raw, hash, expiresAt, nil
}

// HashRefresh returns the SHA-256 hex hash of a raw refresh token.
func HashRefresh(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", sum[:])
}

// ExpiresInSeconds returns whole seconds until exp from now (OAuth2 expires_in).
func ExpiresInSeconds(exp time.Time) int64 {
	secs := int64(time.Until(exp).Seconds())
	if secs < 0 {
		return 0
	}
	return secs
}

// JWKS returns the cached JSON Web Key Set for the public key.
func (m *Manager) JWKS() ([]byte, error) {
	if len(m.jwks) == 0 {
		return nil, errors.New("jwks not initialized")
	}
	out := make([]byte, len(m.jwks))
	copy(out, m.jwks)
	return out, nil
}
