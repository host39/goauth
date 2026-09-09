<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

<img src="docs/images/banner2.png" alt="GoAuth — Ed25519 JWT authentication for your apps" width="720" />

<br /><br />

[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev/)
[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Ed25519 JWKS](https://img.shields.io/badge/Tokens-Ed25519%20JWKS-4A90D9?style=flat)](docs/API.md)
[![Docker](https://img.shields.io/badge/Docker-Supported-2496ED?style=flat&logo=docker&logoColor=white)](Dockerfile)

*Authenticate users here. Verify access tokens anywhere via JWKS.*

GoAuth is a small HTTP authentication server that issues Ed25519-signed JWT access tokens. Client applications authenticate users here; other backends verify access tokens locally using the JWKS endpoint.

</div>

<!-- markdownlint-enable MD033 MD041 -->

## Table of contents

- [Features](#features)
- [Quick start](#quick-start)
- [Integrating your application](#integrating-your-application)
- [Authentication at a glance](#authentication-at-a-glance)
- [Roles](#roles)
- [Security highlights](#security-highlights)
- [Documentation](#documentation)
- [License](#license)

## Features

- **Ed25519-signed JWT access tokens** — short-lived, stateless bearer tokens for API authorization
- **JWKS endpoint** — `GET /.well-known/jwks.json` for local token verification in any service
- **SRP login** — passwords never sent on the wire; server stores SRP verifiers and Argon2id hashes
- **Multi-factor authentication** — TOTP authenticator apps and WebAuthn passkeys
- **Role-based access control** — `administrator`, `manager`, and `user` roles
- **Optional E2EE vault** — client-side encrypted vault slots with server-stored wrap material
- **Account recovery** — optional recovery email, password reset, and advanced vault recovery

## Quick start

### Prerequisites

- Go 1.26+
- [make](https://www.gnu.org/software/make/)
- OpenSSL 1.1.1+ (Ed25519 support)
- PostgreSQL (reachable at the `POSTGRES_*` values in your env file)

### Local development

```bash
git clone git@github.com:atb00ker/goauth.git
cd goauth
cp .env.example .env
```

Generate Ed25519 signing keys (paths must match `ED25519_*_KEY_PATH` in `.env`):

```bash
mkdir -p data
openssl genpkey -algorithm Ed25519 -out ./data/ed25519_private.pem
openssl pkey -in ./data/ed25519_private.pem -pubout -out ./data/ed25519_public.pem
chmod 600 ./data/ed25519_private.pem
```

Start the API server (installs dependencies, migrates, bootstraps an administrator, and runs):

```bash
make dev
```

The API listens on `http://127.0.0.1:8100` by default. Stop the server with Ctrl+C.

Or build and run the binary directly:

```bash
make build
./bin/goauth
```

### Docker

```bash
docker build -t goauth .
docker run --env-file .env -p 8100:8100 goauth
```

The container runs migrations on startup, then starts the API server. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for required environment variables.

For full developer setup, testing, and contribution workflow, see [CONTRIBUTING.md](docs/CONTRIBUTING.md).

## Integrating your application

### Verify access tokens in your backend

1. **Configure matching claims** — set `JWT_ISSUER` and `JWT_AUDIENCE` in GoAuth (defaults: `goauth` / `goauth`). Your verifying services must expect the same `iss` and `aud` values.
2. **Fetch public keys** — `GET /api/v1/auth/.well-known/jwks.json` returns the Ed25519 public key set. Cache it and refresh periodically.
3. **Verify access tokens** — validate signature (`alg=EdDSA`), `iss`, `aud`, and `exp`.
4. **Design for the stateless window** — access JWTs remain valid until `ACCESS_TTL` even after logout or role change. Refresh tokens are revoked immediately; design downstream authorization accordingly.

### JWT claims

Access JWTs include:

| Claim  | Description                                                    |
| ------ | -------------------------------------------------------------- |
| `sub`  | User ID                                                        |
| `role` | `administrator`, `manager`, or `user`                          |
| `amr`  | Auth methods used: `pwd`, `otp`, `hwk`, `rcc`                  |
| `acr`  | Authentication assurance level: `aal1` or `aal2`               |

Access tokens do **not** include `username`. Fetch user details from `GET /api/v1/auth/me` when needed.

### Client applications

- Authenticate users via the SRP login flow (see [Authentication at a glance](#authentication-at-a-glance) and [AUTH.md](docs/AUTH.md)).
- Store `access_token` and `refresh_token` securely; rotate via `POST /api/v1/auth/refresh`.
- Recovery email links use a URL **fragment** (`#token=...`) so the token is not sent in Referer headers. Read `location.hash` in your client; the email also includes the raw token on its own line.

Full endpoint reference: [docs/API.md](docs/API.md).

## Authentication at a glance

Login uses **username only** (3–32 characters; letters, digits, and underscore; case-insensitive). Public registration is disabled — administrators create accounts via `POST /api/v1/auth/register`.

```mermaid
sequenceDiagram
    participant Client
    participant GoAuth

    Client->>GoAuth: GET /login/challenge
    GoAuth-->>Client: challenge_id
    Client->>GoAuth: POST /login/begin (username, SRP A)
    GoAuth-->>Client: srp_salt, server_public (B)
    Client->>GoAuth: POST /login/finish (client_proof)
    alt MFA not required
        GoAuth-->>Client: access_token, refresh_token
    else MFA required
        GoAuth-->>Client: mfa_token
        Client->>GoAuth: POST /mfa/verify (TOTP, recovery code, or passkey)
        GoAuth-->>Client: access_token, refresh_token
    end
```

For account states, MFA enrollment, recovery flows, and step-up authentication, see [AUTH.md](docs/AUTH.md).

## Roles

| Role            | Capabilities                                                                        |
| --------------- | ----------------------------------------------------------------------------------- |
| `administrator` | Create users, list users, delete users, change roles and usernames                  |
| `manager`       | List users (read-only)                                                              |
| `user`          | Own account (`/api/v1/auth/me`, login/refresh/logout, change own username/password) |

The first administrator is created with `make createuser` (or `go run ./src/cmd/createuser`). Administrators then create other accounts via `POST /api/v1/auth/register` (including other administrators or managers by setting `role`).

## Security highlights

- **Access tokens are stateless.** After logout, password change, username change, role demotion, or account deletion, an access JWT may remain valid until `ACCESS_TTL` expires. Downstream services that trust JWT `role` via JWKS alone inherit that window.
- **Refresh tokens** are opaque, hashed at rest, and rotated on each refresh. Reusing a revoked refresh token revokes all refresh sessions for that user.
- **Passwords** depend on `APP_ENV`: local accepts length-only (8–128); production requires ≥12 characters with uppercase, lowercase, digit, and symbol.
- **MFA** is optional in `APP_ENV=local` by default and required for configured roles in production. Pre-MFA `mfa_token` JTIs are single-use after successful verify/enroll finish.
- **Production checklist** — bind behind TLS, set `CORS_ALLOW_ORIGINS` explicitly, use `POSTGRES_SSLMODE=require` (or `verify-full`), set `MFA_ENCRYPTION_KEY`, and set `KVSTORE_URL` when running multiple instances. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Documentation

| Document | Description |
| -------- | ----------- |
| [API reference](docs/API.md) | Full endpoint table with auth requirements |
| [Configuration](docs/CONFIGURATION.md) | Environment variables and production checklist |
| [Authentication guide](docs/AUTH.md) | Account states, MFA, and recovery flows |
| [Contributing](docs/CONTRIBUTING.md) | Developer setup, testing, and guidelines |
| [ADR-001: Authentication](docs/adr/001-AUTH.md) | Design rationale for auth architecture |
| [ADR-002: E2EE](docs/adr/002-E2EE.md) | Client-side end-to-end encryption design |

## License

[MIT](LICENSE) — Copyright (c) 2026 Ajay Tripathi
