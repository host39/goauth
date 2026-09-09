package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

type MFARecoveryCode struct {
	ent.Schema
}

func (MFARecoveryCode) Fields() []ent.Field {
	return []ent.Field{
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
		field.String("code_hash").
			NotEmpty().
			Sensitive(),
	}
}

func (MFARecoveryCode) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).
			Ref("mfa_recovery_codes").
			Field("user_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (MFARecoveryCode) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("user_id", "code_hash").Unique(),
		index.Fields("user_id"),
	}
}
