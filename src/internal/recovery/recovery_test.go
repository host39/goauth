package recovery

import "testing"

func TestHashSecretNormalizesDashes(t *testing.T) {
	a := HashSecret("abcd-efgh-ijkl-mnop")
	b := HashSecret("ABCDEFGHIJKLMNOP")
	if a != b {
		t.Fatalf("expected normalized hashes to match")
	}
}

func TestValidateEmail(t *testing.T) {
	if err := ValidateEmail("user@example.com"); err != nil {
		t.Fatalf("valid email rejected: %v", err)
	}
	if err := ValidateEmail("not-an-email"); err == nil {
		t.Fatal("expected invalid email error")
	}
}

func TestFormatDashedCode(t *testing.T) {
	got := FormatDashedCode("abcdefghijklmnop")
	if got != "ABCD-EFGH-IJKL-MNOP" {
		t.Fatalf("got %q", got)
	}
}

func TestGenerateToken(t *testing.T) {
	a, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("expected unique tokens")
	}
}
