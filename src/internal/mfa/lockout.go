package mfa

import (
	"time"
)

// Lockout tracks MFA failure state for a user.
type Lockout struct {
	MaxFailures int
	LockoutTTL  time.Duration
}

// RecordFailure returns updated failed count and optional lock deadline.
func (l Lockout) RecordFailure(failedCount int) (newCount int, lockedUntil *time.Time) {
	newCount = failedCount + 1
	if newCount >= l.MaxFailures {
		until := time.Now().UTC().Add(l.LockoutTTL)
		return newCount, &until
	}
	return newCount, nil
}
