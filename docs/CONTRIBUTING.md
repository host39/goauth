# Contributing

**Developers:** this guide covers local setup, testing, and contribution workflow for GoAuth. Usage and integration are in [README.md](../README.md); API endpoints in [API.md](API.md); environment variables in [CONFIGURATION.md](CONFIGURATION.md).

## Prerequisites

- Go 1.26+
- [make](https://www.gnu.org/software/make/)
- OpenSSL 1.1.1+ (Ed25519 support)
- PostgreSQL (reachable at the `POSTGRES_*` values in your env file)

## Environment

Copy `.env.example` to `.env` before `make install`, `make migrate`, or `make dev`. The Makefile uses `-include .env`, so `make install` works without it, but migrate, createuser, and dev need configured values.

```bash
git clone git@github.com:atb00ker/goauth.git
cd goauth
cp .env.example .env
```

`.env` is gitignored; never commit secrets.

Optional env overrides:

- **Local chaining:** set `ENV_PATH=/path/to/secrets.env` in `.env` (up to 10 hops; merges additively).
- **Production / alternate entry:** `export ENV_GOAUTH=/path/to/.env` in the shell (not inside `.env`).

```bash
# In .env:
# ENV_PATH=/path/to/goauth.secrets.env

# Or in shell for production / alternate entry:
export ENV_GOAUTH=/path/to/.env
```

### Ed25519 signing keys (Linux)

GoAuth does **not** generate signing keys. Create them once before the first run (paths must match `ED25519_PRIVATE_KEY_PATH` and `ED25519_PUBLIC_KEY_PATH` in `.env`, default `./data/`):

```bash
mkdir -p data
openssl genpkey -algorithm Ed25519 -out ./data/ed25519_private.pem
openssl pkey -in ./data/ed25519_private.pem -pubout -out ./data/ed25519_public.pem
chmod 600 ./data/ed25519_private.pem
```

Produces PKCS#8 private and PKIX public PEMs. If either file is missing, the server exits at startup.

### Install and first run

```bash
make install
make migrate
make createuser
make check
```

Run the server after setup:

```bash
make dev
```

### Outbound Emails

Set `SMTP_HOST` and related variables in `.env` to send email through a third-party SMTP provider (Gmail, Outlook, etc.). See `.env.example` for provider-specific examples. When `SMTP_HOST` is unset in local development (`APP_ENV=local`), outbound email is printed to the console.

### Logging

GoAuth writes structured JSON logs to stdout. Set `LOG_LEVEL` (`debug`, `info`, `warn`, `error`; default `info`) in `.env`. A PII-safe handler redacts sensitive fields before output: never log email addresses, recovery email, passwords, tokens, or request bodies. `username` and `user_id` are safe to log. HTTP access logs include `request_id`, `method`, `path`, `status`, and `duration_ms` only.

`message` is a stable event ID, not a sentence: `<repo>.<operation>.<action>.<status>` (usually four parts; a fifth is allowed only for a fixed subsystem such as `imap`, `smtp`, or `webauthn`). Dots separate parts; hyphens join words (`connection-failed`). The first part equals `service`. Do not put filenames or HTTP status in `message` — use extras. HTTP access lines use `*.http.request.completed`.

#### Log Schema

| Field                                     | Description                                                                  |
| ----------------------------------------- | ---------------------------------------------------------------------------- |
| `timestamp`                               | ISO-8601 UTC                                                                 |
| `level`                                   | `debug`, `info`, `warn`, or `error`                                          |
| `service`                                 | `goauth`                                                                     |
| `message`                                 | Event ID `^[a-z0-9-]+(\.[a-z0-9-]+){2,4}$`                                   |
| `request_id`                              | HTTP APIs only; echoed in `X-Request-Id` response header                     |
| `method`, `path`, `status`, `duration_ms` | HTTP access logs                                                             |
| `error`                                   | Sanitized failure detail (no secrets or request bodies)                      |
| `user_id`, `username`, `role`             | Optional identity (never email)                                              |

## Make targets

| Target                         | Description                                                                     |
| ------------------------------ | ------------------------------------------------------------------------------- |
| `make help`                    | List targets                                                                    |
| `make install`                 | Download module dependencies                                                    |
| `make generate`                | Regenerate Ent client from `src/db/schema` (commit output after schema changes) |
| `make migrate`                 | Apply pending SQL migrations (Postgres must already be up)                      |
| `make migration MSG=name`      | Scaffold a new migration pair (MSG=name)                                        |
| `make createuser`              | Bootstrap an administrator (`CREATEUSER_*` from `.env`)                         |
| `make update` / `make upgrade` | Refresh / upgrade Go modules                                                    |
| `make test`                    | Migrate and run tests against the test database (`.env.test`)                   |
| `make check`                   | generate, tidy, format, vet, and test                                           |
| `make ci`                      | Check-only: format diff, vet, and test                                          |
| `make clean`                   | Remove build artifacts                                                          |

## Repository layout

```text
src/
  cmd/              # goauth, migrate, and createuser entrypoints
  internal/         # auth, config, database, e2ee, limiter, logging, mailer, mfa, recovery, repository, srp, token, username
  db/               # Ent schema (hand-written), generated client, and SQL migrations
    schema/         # hand-written Ent schemas
    ent/            # generated Ent client (make generate)
    roles/          # role string constants (shared by schema and app)
    migrations/
  tests/            # integration tests (must live under src/ to import internal/)
```

Data access uses [Ent](https://entgo.io/) (schema-as-code ORM) with [golang-migrate](https://github.com/golang-migrate/migrate) versioned SQL migrations. Handlers talk to repository interfaces only.

Migrations live under `src/db/migrations` (fixed path in code — not configurable via `.env`).

## Schema and migrations

The Ent Go client under `src/db/ent/` (for example `client.go`, `user/`, `refreshtoken/`) is **committed to git**. Hand-written schema lives in `src/db/schema/`; only the Ent compiler cache (`src/db/.entc/`) is gitignored. After changing schemas, run `make generate` and commit the regenerated files under `src/db/ent/` alongside your schema edit.

SQL migrations under `src/db/migrations/` are **hand-written** (Ent does not generate them here). Workflow:

1. Edit schemas under [`src/db/schema`](../src/db/schema).
2. Run `make generate` and commit the regenerated Ent client.
3. Scaffold SQL with `make migration MSG=describe_change` (creates files under `src/db/migrations/`).
4. Write the `.up.sql` and `.down.sql` migration SQL (PostgreSQL-native).
5. Apply with `make migrate`.

Migrations are stored at `src/db/migrations` (hardcoded — not overridable via `.env`). Role string values are defined in [`src/db/roles`](../src/db/roles); SQL CHECK constraints must stay in sync.

Tests apply the same SQL migrations as production via `src/tests/support.OpenForTest`.

Test-only helpers (database reset, in-memory mailer, token key fixtures) live under `src/tests/support/`. Do not add `*Test*` or `for tests` APIs to `src/internal/`.

## Architecture notes

User-visible auth behavior: [AUTH.md](AUTH.md). Design decisions and threat model: [adr/001-AUTH.md](adr/001-AUTH.md).

- HTTP handlers in `src/internal/auth` depend on `repository` interfaces only (no Ent imports).
- Other internal packages: `e2ee`, `limiter`, `logging`, `mailer`, `mfa`, `recovery`, `repository`, `srp`, `token`, `username`.
- Ent implementations live in `src/internal/repository/ent_*.go`.
- Ent schema lives in `src/db/schema/`; generated client in `src/db/ent/`; SQL migrations under `src/db/migrations/`.
- Database connection and golang-migrate apply logic live in `src/internal/database`.
- Access JWTs: Ed25519 via `golang-jwt`; login passwords: Argon2id on the server; refresh tokens: opaque hashed rows.
- Roles (`user`, `manager`, `administrator`) are stored on the user row and returned from `/auth/me`. Admin routes re-load the role from the DB so permission changes apply immediately.
- Users authenticate with username (validation in `src/internal/username`). Usernames are 3–32 characters, letters/digits/underscore only, stored lowercase for case-insensitive uniqueness.
- Bootstrap administrators with `src/cmd/createuser` (`make createuser`); `POST /auth/register` is administrator-only.
- Refresh reuse detection revokes all refresh sessions for that user.
- MFA: TOTP (`github.com/pquerna/otp`) and WebAuthn (`github.com/go-webauthn/webauthn`). TOTP secrets encrypted at rest with `MFA_ENCRYPTION_KEY`.
- Outbound email: `src/internal/mailer` (SMTP or console in local dev; send-only, no persistence).
- `APP_ENV=local` makes MFA optional by default; production requires `MFA_ENCRYPTION_KEY` and enforces `MFA_REQUIRED_ROLES` (default all roles).
- Access JWTs include `amr` and `acr` for downstream assurance policy.
- After schema changes: `make generate` then `make migrate`. Integration tests cover MFA flows in `src/tests/mfa_test.go`.

Other services verify JWTs using `GET /api/v1/auth/.well-known/jwks.json` and do not need a runtime dependency on GoAuth beyond that endpoint.
