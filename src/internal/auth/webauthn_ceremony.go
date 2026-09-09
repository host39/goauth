package auth

import (
	"encoding/json"
	"errors"

	"github.com/go-webauthn/webauthn/webauthn"
)

// webAuthnCeremonyBlob is the persisted form of a WebAuthn ceremony.
type webAuthnCeremonyBlob struct {
	Session         webauthn.SessionData `json:"session"`
	StepUpSatisfied bool                 `json:"step_up_satisfied,omitempty"`
}

func marshalCeremonyBlob(session webauthn.SessionData, stepUpSatisfied bool) ([]byte, error) {
	return json.Marshal(webAuthnCeremonyBlob{
		Session:         session,
		StepUpSatisfied: stepUpSatisfied,
	})
}

func unmarshalCeremonyBlob(data []byte) (webauthn.SessionData, bool, error) {
	var envelope webAuthnCeremonyBlob
	if err := json.Unmarshal(data, &envelope); err != nil {
		return webauthn.SessionData{}, false, err
	}
	if envelope.Session.Challenge == "" {
		return webauthn.SessionData{}, false, errors.New("invalid ceremony blob")
	}
	return envelope.Session, envelope.StepUpSatisfied, nil
}
