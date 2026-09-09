package repository

import (
	"errors"

	"github.com/atb00ker/goauth/src/db/ent"
)

var ErrNotFound = errors.New("not found")
var ErrConflict = errors.New("conflict")
var ErrRefreshReuse = errors.New("refresh token reuse")
var ErrRefreshExpired = errors.New("refresh token expired")

func mapConstraint(err error) error {
	if ent.IsConstraintError(err) {
		return ErrConflict
	}
	return err
}

func mapNotFound(err error) error {
	if ent.IsNotFound(err) {
		return ErrNotFound
	}
	return err
}
