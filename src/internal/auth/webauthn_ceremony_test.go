package auth

import (
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestMarshalCeremonyBlobRoundTrip(t *testing.T) {
	t.Parallel()

	session := webauthn.SessionData{
		Challenge: "challenge-123",
		UserID:    []byte("user-1"),
	}

	data, err := marshalCeremonyBlob(session, true)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	gotSession, stepUpSatisfied, err := unmarshalCeremonyBlob(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if gotSession.Challenge != session.Challenge {
		t.Fatalf("challenge=%q want %q", gotSession.Challenge, session.Challenge)
	}
	if !stepUpSatisfied {
		t.Fatal("expected step_up_satisfied=true")
	}
}

func TestUnmarshalCeremonyBlobRejectsRawSessionData(t *testing.T) {
	t.Parallel()

	session := webauthn.SessionData{
		Challenge: "legacy-challenge",
		UserID:    []byte("user-2"),
	}
	data, err := json.Marshal(session)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	if _, _, err := unmarshalCeremonyBlob(data); err == nil {
		t.Fatal("expected error for raw SessionData JSON")
	}
}
