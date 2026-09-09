package mfa

import (
	"encoding/base32"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	totpIssuer = "GoAuth"
	totpPeriod = 30
)

// GenerateTOTPSecret creates a new base32 TOTP secret and provisioning URI.
func GenerateTOTPSecret(accountName string) (secret string, uri string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: accountName,
		Period:      totpPeriod,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// TOTPProvisioningURI rebuilds an otpauth:// URI for an existing base32 secret.
func TOTPProvisioningURI(accountName, secret string) (string, error) {
	secretBytes, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: accountName,
		Period:      totpPeriod,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
		Secret:      secretBytes,
	})
	if err != nil {
		return "", err
	}
	return key.URL(), nil
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	secret = strings.TrimSpace(strings.ToUpper(secret))
	secret = strings.TrimRight(secret, "=")
	dec := base32.StdEncoding.WithPadding(base32.NoPadding)
	out, err := dec.DecodeString(secret)
	if err != nil {
		return base32.StdEncoding.DecodeString(secret)
	}
	return out, nil
}

// ValidateTOTP checks a TOTP code against the secret with clock skew tolerance.
// skew is the number of 30-second steps accepted before and after the current time.
func ValidateTOTP(secret, code string, skew int) (bool, int64, error) {
	step := int64(totpPeriod)
	now := time.Now().UTC()
	counter := now.Unix() / step

	for offset := -skew; offset <= skew; offset++ {
		t := time.Unix((counter+int64(offset))*step, 0)
		ok, err := totp.ValidateCustom(code, secret, t, totp.ValidateOpts{
			Period:    totpPeriod,
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			return false, 0, err
		}
		if ok {
			return true, counter + int64(offset), nil
		}
	}
	return false, 0, nil
}
