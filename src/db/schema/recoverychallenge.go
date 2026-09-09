package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

const (
	RecoveryKindPasswordReset = "password_reset"
	RecoveryKindAdvanced      = "advanced"
)

type RecoveryChallenge struct {
	ent.Schema
}

func (RecoveryChallenge) Fields() []ent.Field {
	return []ent.Field{
		field.Time("expires_at"),
		field.Time("used_at").
			Optional().
			Nillable(),
		field.Time("created_at").
			Default(time.Now).
			Immutable(),
		field.String("id").
			Immutable().
			NotEmpty(),
		field.String("user_id").
			Immutable().
			NotEmpty(),
		field.Enum("kind").
			Values(RecoveryKindPasswordReset, RecoveryKindAdvanced),
		field.String("secret_hash").
			NotEmpty().
			Sensitive(),
	}
}

func (RecoveryChallenge) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).
			Ref("recovery_challenges").
			Field("user_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (RecoveryChallenge) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("user_id"),
		index.Fields("expires_at"),
	}
}
