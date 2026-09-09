# Configuration

Environment variables for GoAuth. See [`.env.example`](../.env.example) for annotated defaults and provider-specific SMTP and MFA comments.

## Production checklist

Before deploying to production, ensure:

- `APP_ENV=production`
- `MFA_ENCRYPTION_KEY` is set (32-byte AES key, base64url)
- `POSTGRES_SSLMODE=require` or `verify-full` for remote Postgres
- `CORS_ALLOW_ORIGINS` is set explicitly (wildcards rejected in production)
- `KVSTORE_URL` is set when running multiple instances (shared rate limits, lockout, MFA JTI burn, login challenges)
- GoAuth is bound to a private interface or placed behind a reverse proxy with TLS
- Ed25519 signing keys exist at `ED25519_PRIVATE_KEY_PATH` and `ED25519_PUBLIC_KEY_PATH`

## Environment variables

| Variable                                                              | Description                                                                                                            |
| --------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `HOST`                                                                | Listen host (default `127.0.0.1`)                                                                                      |
| `PORT`                                                                | Listen port (default `8100`)                                                                                           |
| `POSTGRES_USER`                                                       | PostgreSQL user                                                                                                        |
| `POSTGRES_PASSWORD`                                                   | PostgreSQL password                                                                                                    |
| `POSTGRES_HOST`                                                       | PostgreSQL host (default `localhost`)                                                                                  |
| `POSTGRES_PORT`                                                       | PostgreSQL port (default `5450`)                                                                                       |
| `POSTGRES_DATABASE`                                                   | PostgreSQL database name                                                                                               |
| `POSTGRES_SSLMODE`                                                    | PostgreSQL TLS mode (default `disable`; use `require` or `verify-full` in production)                                  |
| `JWT_ISSUER`                                                          | Access token `iss` claim (default `goauth`)                                                                            |
| `JWT_AUDIENCE`                                                        | Access token `aud` claim (default `goauth`)                                                                            |
| `ACCESS_TTL`                                                          | Access token lifetime (Go duration, default `15m`)                                                                     |
| `REFRESH_TTL`                                                         | Refresh token lifetime (Go duration, default `720h`)                                                                   |
| `ED25519_PRIVATE_KEY_PATH`                                            | PEM private key path                                                                                                   |
| `ED25519_PUBLIC_KEY_PATH`                                             | PEM public key path                                                                                                    |
| `CORS_ALLOW_ORIGINS`                                                  | Comma-separated origins (default: empty / deny cross-origin)                                                           |
| `APP_ENV`                                                             | `local` (MFA optional by default) or `production` (hardened defaults)                                                  |
| `MFA_REQUIRED_ROLES`                                                  | Comma-separated roles that must complete MFA (production default: all roles)                                           |
| `MFA_ENCRYPTION_KEY`                                                  | 32-byte AES key, base64url (required when not `local`)                                                                 |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_ORIGINS` / `WEBAUTHN_RP_DISPLAY_NAME` | Passkey relying party settings                                                                                         |
| `MFA_MAX_FAILURES` / `MFA_LOCKOUT_TTL`                                | MFA attempt lockout (default `5` / `15m`)                                                                              |
| `MFA_TOKEN_TTL`                                                       | Pre-MFA challenge JWT lifetime (default `5m`); JTIs are single-use after success                                       |
| `LOGIN_CHALLENGE_TTL`                                                 | Login SRP challenge lifetime (default `120s`); each `challenge_id` is single-use on success                            |
| `MFA_TOTP_SKEW`                                                       | TOTP clock skew in 30s steps accepted before/after now (default `1`, max `10`)                                         |
| `KVSTORE_URL`                                                         | Optional Valkey URL for shared IP rate limit, password lockout, MFA JTI burn, and login challenges (unset = in-memory) |
| `SMTP_HOST`                                                           | SMTP server hostname (unset in `local` = console output; unset in production = disabled)                               |
| `SMTP_PORT`                                                           | SMTP port (default `587` for STARTTLS, `465` for SSL)                                                                  |
| `SMTP_TLS_MODE`                                                       | `starttls` (default) or `ssl` (implicit TLS)                                                                           |
| `SMTP_USERNAME` / `SMTP_PASSWORD`                                     | SMTP credentials (app passwords for Gmail, etc.)                                                                       |
| `SMTP_FROM`                                                           | Sender email address (required when `SMTP_HOST` is set)                                                                |
| `SMTP_FROM_NAME`                                                      | Optional display name for the sender                                                                                   |
| `RECOVERY_PASSWORD_TOKEN_TTL`                                         | Self-serve reset token lifetime (default `1h`)                                                                         |
| `RECOVERY_ADVANCED_TOKEN_TTL`                                         | Advanced recovery token lifetime (default `30m`)                                                                       |
| `RECOVERY_APP_BASE_URL`                                               | Base URL for recovery links in email (optional; token only if unset)                                                   |
| `CREATEUSER_USERNAME`                                                 | Username for `createuser` CLI (`.env` / env; optional `-username` overrides)                                           |
| `CREATEUSER_PASSWORD`                                                 | Password for `createuser` CLI (`.env` / env; otherwise prompted)                                                       |

## Optional env overrides

- **Local chaining:** set `ENV_PATH=/path/to/secrets.env` in `.env` (up to 10 hops; merges additively).
- **Production / alternate entry:** `export ENV_GOAUTH=/path/to/.env` in the shell (not inside `.env`).
