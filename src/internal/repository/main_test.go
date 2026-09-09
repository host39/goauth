package repository_test

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("ENV_GOAUTH") == "" {
		wd, err := os.Getwd()
		if err == nil {
			for {
				if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
					_ = os.Setenv("ENV_GOAUTH", filepath.Join(wd, ".env.test"))
					break
				}
				parent := filepath.Dir(wd)
				if parent == wd {
					break
				}
				wd = parent
			}
		}
	}
	os.Exit(m.Run())
}
