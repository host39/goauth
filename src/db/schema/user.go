package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/atb00ker/goauth/src/db/roles"
)

type User struct {
	ent.Schema
}

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.Time("created_at").
			Default(time.Now).
			Immutable(),
		field.Time("totp_confirmed_at").
			Optional().
			Nillable(),
		field.Time("mfa_locked_until").
			Optional().
			Nillable(),
		field.Time("recovery_email_set_at").
			Optional().
			Nillable(),
		field.Int64("totp_last_step").
			Optional().
			Nillable(),
		field.Int("mfa_failed_count").
			Default(0),
		field.Bool("mfa_enabled").
			Default(false),
		field.String("id").
			Immutable().
			NotEmpty(),
		field.String("username").
			NotEmpty().
			MaxLen(32).
			Comment("Stored lowercase for case-insensitive uniqueness"),
		field.String("password_hash").
			NotEmpty().
			Sensitive(),
		field.String("srp_salt").
			NotEmpty().
			Comment("Public per-user SRP salt (base64url)"),
		field.String("srp_verifier").
			NotEmpty().
			Sensitive().
			Comment("SRP verifier v = g^x mod N (base64url)"),
		field.Enum("role").
			Values(roles.User, roles.Manager, roles.Administrator).
			Default(roles.User),
		field.String("totp_secret_ciphertext").
			Optional().
			Nillable().
			Sensitive(),
		field.String("totp_secret_nonce").
			Optional().
			Nillable().
			Sensitive(),
		field.String("totp_pending_ciphertext").
			Optional().
			Nillable().
			Sensitive().
			Comment("Pending TOTP secret during rebind; live secret stays until confirm"),
		field.String("totp_pending_nonce").
			Optional().
			Nillable().
			Sensitive(),
		field.String("recovery_email_hash").
			Optional().
			Nillable().
			Sensitive().
			Comment("Argon2id hash of normalized recovery email; server never stores plaintext"),
		field.String("e2ee_name").
			Optional().
			Nillable().
			MaxLen(2100).
			Sensitive().
			Comment("Opaque sealed name blob: nonce.ct base64url"),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("refresh_tokens", RefreshToken.Type).
			Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("mfa_recovery_codes", MFARecoveryCode.Type).
			Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("webauthn_credentials", WebAuthnCredential.Type).
			Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("webauthn_sessions", WebAuthnSession.Type).
			Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("recovery_challenges", RecoveryChallenge.Type).
			Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("e2ee_vault_slots", E2EEVaultSlot.Type).
			Annotations(entsql.OnDelete(entsql.Cascade)),
	}
}

func (User) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("username").Unique(),
	}
}
