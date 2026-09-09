# Authentication guide

Account states, MFA options, and recovery paths in GoAuth.

For API endpoints, see [API.md](API.md). For environment variables, see [CONFIGURATION.md](CONFIGURATION.md) and [`.env.example`](../.env.example). For design rationale, see [ADR-001](adr/001-AUTH.md) and [ADR-002](adr/002-E2EE.md).

Path shorthand: unless noted otherwise, paths like `/auth/...` mean `/api/v1/auth/...` (the HTTP mount prefix is `/api/v1/auth`).

## Overview

- **Username + password** start every login via **SRP-6a PAKE** (password never sent on the wire; server stores Argon2id step-up hash plus SRP verifier).
- Identity is **username only** by default (3–32 characters; letters, digits, underscore; case-insensitive).
- Accounts are created by administrators (`make createuser`, then `POST /auth/register`).
- **Recovery email is optional** — users who enroll trade some privacy for account recovery.

## Step-up authentication

Sensitive changes use one of two patterns:

| Pattern                            | When                                                        | Examples                                                                  |
| ---------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------- |
| **AAL2 access token** (`acr=aal2`) | Session already completed MFA; endpoint calls `requireAAL2` | Change password; `PATCH /me` username; admin user APIs                    |
| **Password in body**               | Re-check password without MFA                               | Set/clear recovery email; `PATCH /me` vault wrap                          |
| **Password + MFA proof in body**   | Re-check credentials for MFA mutations                      | Disable TOTP; delete passkey; generate recovery codes; rebind MFA factors |

Bearer-only (no AAL2, no password): `PATCH /me` with `e2ee_name` alone when a vault already exists.

Do not mix the patterns casually: AAL2 proves a recent MFA session; body proof re-authenticates for high-impact MFA mutations. Recovery email and E2EE name/vault are MFA-orthogonal.

## Account states

During login and recovery, an account moves through these states:

| State                                                   | How you get here                                       | What you can do next                                                                                    |
| ------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| **Logged out**                                          | Default; after logout                                  | Start SRP login (`GET /auth/login/challenge`, then `POST /auth/login/begin`, `POST /auth/login/finish`) |
| **MFA required** (`mfa_required`)                       | Password accepted; MFA enrolled                        | Complete second factor with `POST /auth/mfa/verify` (TOTP, passkey, or recovery code)                   |
| **MFA enrollment required** (`mfa_enrollment_required`) | Password accepted; role requires MFA but none enrolled | Enroll TOTP or WebAuthn using the returned `mfa_token`                                                  |
| **Fully authenticated**                                 | Login or MFA step completed                            | Use access and refresh tokens; call protected endpoints                                                 |
| **MFA locked out**                                      | Too many failed second-factor attempts                 | Wait for lockout to expire, or use advanced recovery if recovery email is enrolled                      |

A successful login returns `access_token` and `refresh_token`. An MFA challenge returns `mfa_token` instead.

## Authentication factors

| Factor             | Required?        | Notes                                                                           |
| ------------------ | ---------------- | ------------------------------------------------------------------------------- |
| Password           | **Always**       | First login step                                                                |
| TOTP / WebAuthn    | Policy-dependent | See `APP_ENV` / `MFA_REQUIRED_ROLES` in README                                  |
| MFA recovery codes | **Optional**     | Generate via `POST /auth/mfa/recovery/generate`                                 |
| Recovery email     | **Optional**     | Enroll via `PUT /auth/recovery/email` — requires password only (no MFA proof)   |

## Login flow

1. **Challenge** — `GET /auth/login/challenge` returns a one-time `challenge_id` (TTL via `LOGIN_CHALLENGE_TTL`).
2. **Begin** — `POST /auth/login/begin` with `challenge_id`, `username`, and SRP client public value `A`; response includes `srp_salt` and server public value `B`.
3. **Finish** — `POST /auth/login/finish` with `challenge_id`, `client_public`, and SRP proof `client_proof` (`M1`). Password never appears in the request body.
4. **Response depends on MFA status:**
   - No MFA required (or not yet enrolled and policy allows): returns `access_token`, `refresh_token`, and optional `server_proof` (`M2`).
   - MFA enrolled: returns `mfa_required` and `mfa_token`.
   - MFA required but not enrolled: returns `mfa_enrollment_required` and `mfa_token`.
5. **Second factor** (when required) — complete with one of:
   - TOTP code or recovery code via `POST /auth/mfa/verify`
   - Passkey via `POST /auth/mfa/webauthn/login/begin` then `finish`
6. **Tokens** — on success, receive `access_token` and `refresh_token`.

See the endpoint table in [API.md](API.md) for all auth paths.

## Setting up MFA

### TOTP (authenticator app)

1. `POST /auth/mfa/totp/begin` — returns an `otpauth://` URI to scan. If MFA is already enabled, the request body must include MFA proof (`totp`, `recovery_code`, or WebAuthn assertion fields).
2. `POST /auth/mfa/totp/confirm` with a valid TOTP code — enrollment complete; response includes a new `access_token` and `refresh_token` (AAL2). Existing refresh sessions are revoked.
3. To disable: `DELETE /auth/mfa/totp` (requires MFA proof).

TOTP validation accepts codes from the current 30-second window plus adjacent windows according to `MFA_TOTP_SKEW` (default `1`, i.e. ±30 seconds) to tolerate clock drift between the server and authenticator app.

### WebAuthn (passkey / security key)

1. `POST /auth/mfa/webauthn/register/begin` then `finish` — register a passkey; `finish` returns a new token pair (AAL2) and revokes existing refresh sessions.
2. Repeat to add backup keys.
3. List keys: `GET /auth/mfa/webauthn/credentials`.
4. Remove a key: `DELETE /auth/mfa/webauthn/credentials/{id}` (requires MFA proof).

When MFA is already enabled, registering an additional passkey requires step-up once at `register/begin`; `register/finish` completes the ceremony without a second factor prompt. When the bearer access token already has `acr=aal2`, `register/begin` does not require a separate MFA proof body; clients adding a passkey from an authenticated session only need the registration ceremony.

### Recovery codes

Recovery codes are backup factors only: at least one primary MFA method (TOTP or passkey) must remain enrolled. When you remove the last primary method (`DELETE /auth/mfa/totp` or `DELETE /auth/mfa/webauthn/credentials/{id}`), the server also deletes any unused recovery codes for that account.

## Recovery email

### Enroll or remove

| Action        | Endpoint                      | Requires                                       |
| ------------- | ----------------------------- | ---------------------------------------------- |
| Set or change | `PUT /auth/recovery/email`    | `email`, `password`                            |
| Remove        | `DELETE /auth/recovery/email` | `password`                                     |

The server stores an **Argon2id hash** of the normalized address — never plaintext and never a decryptable ciphertext. `/auth/me` returns `recovery_email_enabled: true|false` and, when enabled, `recovery_email_set_at` (RFC3339 timestamp of enrollment).

See [ADR-002](adr/002-E2EE.md) for how this fits client-side E2E encryption.

## Recovery paths

### Self-serve password reset (forgot password, still have MFA)

```mermaid
sequenceDiagram
  participant User
  participant API as GoAuth
  participant Mail as SMTP
  User->>API: POST /auth/recovery/password/begin username + email
  API->>Mail: reset email to provided address if hash matches
  API-->>User: generic OK
  User->>API: POST /auth/recovery/password/complete token + MFA + new_password
  API-->>User: ok
```

- Begin requires `username` and `email`. The email is verified against the stored hash; mail is sent only to the address the user typed.
- Begin always returns the same generic message (no username enumeration).
- Complete requires a valid token **and** MFA proof (TOTP, recovery code, or WebAuthn).
- Email links use a URL fragment (`#token=...`) so the token is not sent as a query string (Referer-safe). The email body also includes the raw token on its own line for clients that post it to the complete API.
- All refresh sessions are revoked.

### Advanced recovery (lost MFA, optional password)

Requires recovery email **and** at least one vault data-recovery slot (`recovery_phrase` or `webauthn_prf`). Password-only vaults are not eligible.

```mermaid
sequenceDiagram
  participant User
  participant API as GoAuth
  participant Mail as SMTP
  User->>API: POST /auth/recovery/advanced/begin username + email
  API->>Mail: recovery link token T to provided address if hash matches and vault slot exists
  API-->>User: generic OK
  User->>API: POST /auth/recovery/advanced/context token=T
  User->>API: POST /auth/recovery/advanced/webauthn/begin optional
  User->>API: POST /auth/recovery/advanced/complete token, new_password, password_slot
  Note over API: Clears MFA, sets password, re-wraps password slot, may return mfa_enrollment_required
```

- Begin requires `username` and `email`. Email is verified against the stored hash. Mail is sent only when the user has a `recovery_phrase` or `webauthn_prf` vault slot.
- Begin always returns the same generic message (no username enumeration).
- `context` returns `e2ee_vault_initialized`, `e2ee_slots[]`, and `vault_recovery_methods` for the token (no user id/username).
- `webauthn/begin` offers assertion for passkeys linked to `webauthn_prf` slots; run before complete wipes MFA credentials.
- Complete clears TOTP, passkeys, and MFA recovery codes; sets a new password; upserts the password vault slot when the vault is initialized; revokes sessions.
- If the user's role requires MFA, the response is `mfa_enrollment_required` with an `mfa_token`.

### Which path to use

| Situation                                                                | Path                      |
| ------------------------------------------------------------------------ | ------------------------- |
| Lost authenticator, have recovery codes                                  | MFA step at login         |
| Lost password, have MFA + recovery email                                 | Self-serve password reset |
| Lost MFA (and maybe password), recovery email + vault data-recovery slot | Advanced recovery         |
| Lost MFA, recovery email only (no vault data-recovery slot)              | **Cannot recover**        |
| Lost everything, no recovery email                                       | **Cannot recover**        |

## MFA lockout

Failed second-factor attempts trigger a lockout after `MFA_MAX_FAILURES` (default 5) for `MFA_LOCKOUT_TTL` (default 15 minutes). There is no administrator unlock — use advanced recovery when recovery email and a vault data-recovery slot are enrolled.

## Sessions and logout

Password change, username change, role change, MFA changes, and recovery completion revoke **all** refresh tokens. Access JWTs remain valid until `ACCESS_TTL`.

Password change and username self-service changes require `acr=aal2` when MFA is enabled (complete MFA at login first). Vault wrap and recovery-email changes require password only. Token re-issue after those changes preserves the prior `amr`/`acr`.

An `mfa_token` is single-use: after successful MFA verify or enrollment finish, its `jti` is burned until expiry (in-memory, or Valkey when `KVSTORE_URL` is set).

`POST /auth/logout` revokes the provided refresh token. `POST /auth/refresh` rotates the refresh token and returns new tokens.

## What recovery does not do

Resetting your login password restores access to your account — it does **not** decrypt application data that was encrypted with your old password-derived keys in the client. After recovery you may need to re-wrap data keys in the client application. See [ADR-001](adr/001-AUTH.md) and [ADR-002](adr/002-E2EE.md).

## Privacy

- Recovery email addresses are never stored in plaintext; only an Argon2id hash is kept for verification.
- Passwords, TOTP codes, recovery codes, and challenge secrets are never logged.
- Advanced recovery is self-serve when a vault data-recovery slot exists; administrators cannot approve or bypass the ceremony.
- E2E-sealed fields (e.g. real name) are opaque ciphertext on the server; see ADR-002.
