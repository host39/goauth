package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

type WebAuthnCredential struct {
	ent.Schema
}

func (WebAuthnCredential) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{Table: "webauthn_credentials"},
	}
}

func (WebAuthnCredential) Fields() []ent.Field {
	return []ent.Field{
		field.Uint32("sign_count").
			Default(0),
		field.Time("created_at").
			Default(time.Now).
			Immutable(),
		field.Bool("backup_eligible").
			Default(false),
		field.Bool("backup_state").
			Default(false),
		field.String("id").
			Immutable().
			NotEmpty(),
		field.String("user_id").
			Immutable().
			NotEmpty(),
		field.String("attestation_type").
			NotEmpty(),
		field.String("transport").
			Default(""),
		field.String("name").
			Default(""),
		field.Bytes("credential_id").
			NotEmpty().
			Unique(),
		field.Bytes("public_key").
			NotEmpty(),
		field.Bytes("aaguid").
			Default([]byte{}),
	}
}

func (WebAuthnCredential) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).
			Ref("webauthn_credentials").
			Field("user_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (WebAuthnCredential) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("user_id"),
	}
}
