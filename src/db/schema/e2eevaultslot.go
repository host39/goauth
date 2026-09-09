package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

type E2EEVaultSlot struct {
	ent.Schema
}

func (E2EEVaultSlot) Fields() []ent.Field {
	return []ent.Field{
		field.Time("created_at").
			Default(time.Now).
			Immutable(),
		field.Time("updated_at").
			Default(time.Now),
		field.String("id").
			Immutable().
			NotEmpty(),
		field.String("user_id").
			Immutable().
			NotEmpty(),
		field.Enum("slot_type").
			Values("password", "recovery_phrase", "webauthn_prf"),
		field.String("salt").
			NotEmpty().
			MaxLen(64).
			Sensitive(),
		field.String("wrap_blob").
			NotEmpty().
			MaxLen(600).
			Sensitive(),
		field.String("label").
			Default("").
			MaxLen(128),
		field.Bytes("credential_id").
			Optional().
			Nillable().
			Sensitive(),
	}
}

func (E2EEVaultSlot) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).
			Ref("e2ee_vault_slots").
			Field("user_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (E2EEVaultSlot) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("user_id"),
		index.Fields("user_id", "slot_type").
			Unique().
			Annotations(entsql.IndexWhere("slot_type = 'password'")),
		index.Fields("user_id", "credential_id").
			Unique().
			Annotations(entsql.IndexWhere("slot_type = 'webauthn_prf'")),
	}
}
