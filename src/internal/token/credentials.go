package token

import (
	"github.com/atb00ker/goauth/src/internal/srp"
)

// UserCredentials holds password material written at registration or password change.
type UserCredentials struct {
	PasswordHash string
	SRPSalt      string
	SRPVerifier  string
}

// PrepareUserCredentials hashes the password for step-up auth and derives SRP verifier material.
func PrepareUserCredentials(password string) (UserCredentials, error) {
	hash, err := HashPassword(password)
	if err != nil {
		return UserCredentials{}, err
	}
	salt, err := srp.NewSalt()
	if err != nil {
		return UserCredentials{}, err
	}
	verifier, err := srp.DeriveVerifier(password, salt)
	if err != nil {
		return UserCredentials{}, err
	}
	return UserCredentials{
		PasswordHash: hash,
		SRPSalt:      salt,
		SRPVerifier:  verifier,
	}, nil
}
