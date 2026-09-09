package username_test

import (
	"strings"
	"testing"

	"github.com/atb00ker/goauth/src/internal/username"
)

func TestValidate(t *testing.T) {
	valid := []string{
		"alice",
		"user_123",
		"ABC",
		"a_b_c",
	}
	for _, name := range valid {
		if err := username.Validate(name); err != nil {
			t.Errorf("Validate(%q) = %v; want nil", name, err)
		}
	}

	invalid := []string{
		"",
		"ab",
		strings.Repeat("a", 33),
		"bad-user",
		"has space",
		"user@host",
		"not@email.com",
		".alice",
		"alice.",
	}
	for _, name := range invalid {
		if err := username.Validate(name); err == nil {
			t.Errorf("Validate(%q) = nil; want error", name)
		}
	}
}
