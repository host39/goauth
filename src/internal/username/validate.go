package username

import (
	"errors"
	"regexp"
	"strings"
)

var validPattern = regexp.MustCompile(`^[a-zA-Z0-9_]{3,32}$`)

// Validate checks that name is a valid username (3–32 letters, digits, underscore).
func Validate(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("username required")
	}
	if !validPattern.MatchString(name) {
		return errors.New("invalid username")
	}
	return nil
}
