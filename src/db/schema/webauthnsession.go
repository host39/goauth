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

type WebAuthnSession struct {
	ent.Schema
}

func (WebAuthnSession) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{Table: "webauthn_sessions"},
	}
}

func (WebAuthnSession) Fields() []ent.Field {
	return []ent.Field{
		field.Time("expires_at"),
		field.Time("created_at").
			Default(time.Now).
			Immutable(),
		field.String("id").
			Immutable().
			NotEmpty(),
		field.String("user_id").
			Immutable().
			NotEmpty(),
		field.Bytes("session_data").
			NotEmpty().
			Sensitive(),
	}
}

func (WebAuthnSession) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).
			Ref("webauthn_sessions").
			Field("user_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (WebAuthnSession) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("user_id"),
		index.Fields("expires_at"),
	}
}
