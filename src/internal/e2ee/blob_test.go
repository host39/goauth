package e2ee

import "testing"

func TestPackUnpackBlob(t *testing.T) {
	const nonce = "nonce123"
	const ct = "ciphertext456"
	blob := PackBlob(nonce, ct)
	gotNonce, gotCt, err := UnpackBlob(blob)
	if err != nil {
		t.Fatalf("UnpackBlob: %v", err)
	}
	if gotNonce != nonce || gotCt != ct {
		t.Fatalf("got %q %q", gotNonce, gotCt)
	}
}

func TestUnpackBlobInvalid(t *testing.T) {
	_, _, err := UnpackBlob("no-separator")
	if err == nil {
		t.Fatal("expected error")
	}
	_, _, err = UnpackBlob(".ct")
	if err == nil {
		t.Fatal("expected error for empty nonce")
	}
}
