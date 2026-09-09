package srp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFullLoginRoundTrip(t *testing.T) {
	salt, err := NewSalt()
	if err != nil {
		t.Fatalf("salt: %v", err)
	}
	password := "password123"
	verifier, err := DeriveVerifier(password, salt)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	if err := fullLogin("alice", password, salt, verifier); err != nil {
		t.Fatalf("full login: %v", err)
	}
}

func TestFullLoginWrongPassword(t *testing.T) {
	salt, err := NewSalt()
	if err != nil {
		t.Fatalf("salt: %v", err)
	}
	verifier, err := DeriveVerifier("correct", salt)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	if err := fullLogin("alice", "wrong", salt, verifier); err != ErrInvalidProof {
		t.Fatalf("expected invalid proof, got %v", err)
	}
}

func TestDeriveVerifierDeterministic(t *testing.T) {
	saltBytes := make([]byte, srpSaltLen)
	saltBytes[0] = 'A'
	salt := encodeBytes(saltBytes)
	v1, err := DeriveVerifier("test-password", salt)
	if err != nil {
		t.Fatalf("v1: %v", err)
	}
	v2, err := DeriveVerifier("test-password", salt)
	if err != nil {
		t.Fatalf("v2: %v", err)
	}
	if v1 != v2 {
		t.Fatalf("verifier not deterministic")
	}
}

func TestGoldenVectors(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(thisFile), "testdata", "vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Salt     string `json:"salt"`
		Verifier string `json:"verifier,omitempty"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	for i, v := range vectors {
		verifier, err := DeriveVerifier(v.Password, v.Salt)
		if err != nil {
			t.Fatalf("vector %d derive: %v", i, err)
		}
		if v.Verifier != "" && verifier != v.Verifier {
			t.Fatalf("vector %d verifier mismatch", i)
		}
		if err := fullLogin(v.Username, v.Password, v.Salt, verifier); err != nil {
			t.Fatalf("vector %d login: %v", i, err)
		}
	}
}

func TestExportGoldenVector(t *testing.T) {
	if os.Getenv("SRP_EXPORT_VECTORS") == "" {
		t.Skip("set SRP_EXPORT_VECTORS=1 to regenerate vectors")
	}
	salt := encodeBytes([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10})
	verifier, err := DeriveVerifier("password123", salt)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	client, clientPublic, err := BeginClient("alice", "password123", salt)
	if err != nil {
		t.Fatalf("begin client: %v", err)
	}
	server, serverPublic, err := BeginServer("alice", salt, verifier, clientPublic)
	if err != nil {
		t.Fatalf("begin server: %v", err)
	}
	if err := client.SetServerPublic(serverPublic); err != nil {
		t.Fatalf("set server public: %v", err)
	}
	_, clientProof, err := client.ClientProof()
	if err != nil {
		t.Fatalf("client proof: %v", err)
	}
	serverProof, err := server.VerifyClientProof(clientPublic, clientProof)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	out, _ := json.MarshalIndent([]map[string]string{{
		"username":      "alice",
		"password":      "password123",
		"salt":          salt,
		"verifier":      verifier,
		"client_public": clientPublic,
		"server_public": serverPublic,
		"client_proof":  clientProof,
		"server_proof":  serverProof,
	}}, "", "  ")
	t.Log(string(out))
}

func fullLogin(username, password, saltB64, verifierB64 string) error {
	client, clientPublic, err := BeginClient(username, password, saltB64)
	if err != nil {
		return err
	}
	server, serverPublic, err := BeginServer(username, saltB64, verifierB64, clientPublic)
	if err != nil {
		return err
	}
	if err := client.SetServerPublic(serverPublic); err != nil {
		return err
	}
	_, clientProof, err := client.ClientProof()
	if err != nil {
		return err
	}
	serverProof, err := server.VerifyClientProof(clientPublic, clientProof)
	if err != nil {
		return err
	}
	return client.VerifyServerProof(clientProof, serverProof)
}
