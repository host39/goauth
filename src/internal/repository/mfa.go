package repository

import "time"

// HasTOTP reports whether the user has a confirmed TOTP secret.
func (u User) HasTOTP() bool {
	return u.TOTPConfirmedAt != nil
}

// IsMFALocked reports whether MFA attempts are currently blocked.
func (u User) IsMFALocked() bool {
	if u.MFALockedUntil == nil {
		return false
	}
	return time.Now().UTC().Before(*u.MFALockedUntil)
}

// NeedsMFAChallenge reports whether login must continue to MFA after password.
func (u User) NeedsMFAChallenge(mfaRequiredForRole bool) bool {
	if u.MFAEnabled {
		return true
	}
	return mfaRequiredForRole
}

// HasRecoveryEmail reports whether the user enrolled a recovery email.
func (u User) HasRecoveryEmail() bool {
	return u.RecoveryEmailHash != nil && *u.RecoveryEmailHash != ""
}
