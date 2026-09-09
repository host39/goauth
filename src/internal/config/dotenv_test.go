package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeDotEnvFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	return path
}

func loadDotEnvFrom(t *testing.T, path string) {
	t.Helper()
	t.Setenv("ENV_GOAUTH", path)
	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	orig, existed := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("Unsetenv(%q): %v", key, err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(key, orig)
			return
		}
		_ = os.Unsetenv(key)
	})
}

func TestLoadDotEnvStripsInlineComments(t *testing.T) {
	unsetEnvForTest(t, "POSTGRES_DATABASE")
	loadDotEnvFrom(t, writeDotEnvFile(t, "POSTGRES_DATABASE=goauth_test # test db\n"))

	if got := os.Getenv("POSTGRES_DATABASE"); got != "goauth_test" {
		t.Fatalf("POSTGRES_DATABASE: got %q want goauth_test", got)
	}
}

func TestLoadDotEnvParsesQuotedValues(t *testing.T) {
	unsetEnvForTest(t, "HOST")
	loadDotEnvFrom(t, writeDotEnvFile(t, `HOST="127.0.0.1"`+"\n"))

	if got := os.Getenv("HOST"); got != "127.0.0.1" {
		t.Fatalf("HOST: got %q want 127.0.0.1", got)
	}
}

func TestLoadDotEnvDoesNotOverrideExistingEnv(t *testing.T) {
	unsetEnvForTest(t, "POSTGRES_DATABASE")
	unsetEnvForTest(t, "ENV_GOAUTH")
	t.Setenv("POSTGRES_DATABASE", "goauth")
	dir := t.TempDir()
	dotEnvPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(dotEnvPath, []byte("POSTGRES_DATABASE=goauth_test\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	t.Chdir(dir)

	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv("POSTGRES_DATABASE"); got != "goauth" {
		t.Fatalf("POSTGRES_DATABASE: got %q want goauth", got)
	}
}

func TestLoadDotEnvSkipsFullLineComments(t *testing.T) {
	unsetEnvForTest(t, "POSTGRES_DATABASE")
	loadDotEnvFrom(t, writeDotEnvFile(t, "# POSTGRES_DATABASE=goauth_test\n"))

	if _, exists := os.LookupEnv("POSTGRES_DATABASE"); exists {
		t.Fatalf("POSTGRES_DATABASE should remain unset, got %q", os.Getenv("POSTGRES_DATABASE"))
	}
}

func TestLoadDotEnvMissingDefaultFileIsOK(t *testing.T) {
	unsetEnvForTest(t, "ENV_GOAUTH")
	t.Chdir(t.TempDir())

	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
}

func TestLoadDotEnvEnvGoAuthOverridesDotEnv(t *testing.T) {
	unsetEnvForTest(t, "PORT")

	dir := t.TempDir()
	overridePath := filepath.Join(dir, "secrets.env")
	if err := os.WriteFile(overridePath, []byte("PORT=18100\n"), 0o600); err != nil {
		t.Fatalf("write secrets.env: %v", err)
	}
	dotEnvPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(dotEnvPath, []byte("PORT=8100\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	t.Setenv("ENV_GOAUTH", overridePath)
	t.Chdir(dir)

	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv("PORT"); got != "18100" {
		t.Fatalf("PORT: got %q want 18100", got)
	}
}

func TestLoadDotEnvFollowsEnvPathChain(t *testing.T) {
	unsetEnvForTest(t, "ENV_GOAUTH")
	unsetEnvForTest(t, "MFA_ENCRYPTION_KEY")

	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.env")
	if err := os.WriteFile(secretsPath, []byte("MFA_ENCRYPTION_KEY=from-secrets\n"), 0o600); err != nil {
		t.Fatalf("write secrets.env: %v", err)
	}
	dotEnvPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(dotEnvPath, []byte("ENV_PATH="+secretsPath+"\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	t.Chdir(dir)

	if err := LoadDotEnv(); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv("MFA_ENCRYPTION_KEY"); got != "from-secrets" {
		t.Fatalf("MFA_ENCRYPTION_KEY: got %q want from-secrets", got)
	}
}
