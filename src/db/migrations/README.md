# Migrations

Versioned SQL migrations applied by [golang-migrate](https://github.com/golang-migrate/migrate) (MIT).

Files live under `src/db/migrations` (fixed path in code — not configurable via `.env`).

## Naming

```
000001_description.up.sql
000001_description.down.sql
```

Use sequential six-digit prefixes. Write PostgreSQL-native SQL (`TEXT`, `TIMESTAMP`, `BYTEA`, etc.).

The `refresh_tokens` table stores opaque session refresh tokens only. Access JWTs are stateless and are not stored in the database.

## Apply

```bash
make migrate
```

## Add a migration

After changing Ent schemas in [`schema`](../schema) and running `make generate`:

```bash
make migration MSG=describe_change
```

Edit the scaffolded `.up.sql` and `.down.sql` files, then run `make migrate`.

## Tests

Tests use the same SQL migrations as production via `src/tests/support.OpenForTest`.
