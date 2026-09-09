# ADR-001: Authentication

|            |                                                                       |
| ---------- | --------------------------------------------------------------------- |
| **Status** | Accepted                                                              |
| **Date**   | 2026                                                                  |
| **Scope**  | GoAuth — login, MFA, tokens, sessions, optional email recovery        |

## Context

GoAuth is a standalone JWT issuer. Client applications authenticate users against this service; other backends verify access tokens locally via `GET /api/v1/auth/.well-known/jwks.json`.

Constraints that shaped this design:

- **Privacy** — username-only identity by default; recovery email is opt-in.
- **Defense in depth** — MFA for production roles; TOTP and recovery-email secrets encrypted at rest; refresh token rotation and reuse detection.
- **No silent admin reset** — administrators cannot clear MFA or reset passwords via admin APIs; advanced recovery is self-serve when vault data-recovery slots exist.
- **Data confidentiality boundary** — sensitive application data may be encrypted in the client before it reaches other backends. GoAuth provides standard authentication only.

User-visible flows and account states are documented in [AUTH.md](../AUTH.md).

## Decision

Adopt **standard authentication** with **optional email-assisted recovery**:

1. **Primary factor** — SRP-6a PAKE login over TLS with one-time server challenge; password never sent on the wire. Server stores Argon2id hash (step-up re-auth) plus Argon2-derived SRP verifier (`srp_salt`, `srp_verifier`).
2. **Second factors** — TOTP and WebAuthn (hardware keys). Enforcement via `APP_ENV` and `MFA_REQUIRED_ROLES`.
3. **MFA recovery codes** — optional one-time codes for lost authenticator scenarios. See [AUTH.md](../AUTH.md).
4. **Optional recovery email** — stored as Argon2id hash of the normalized address (never plaintext; never server-decryptable). Enrollment status on `/auth/me` only. See [ADR-002](002-E2EE.md).
5. **Self-serve password reset** — for users who forgot their password but retain MFA. Email token plus MFA proof required.
6. **Advanced recovery** — for users who lost MFA (and optionally password). Self-serve when recovery email and a vault `recovery_phrase` or `webauthn_prf` slot exist: email token, client unlocks DEK, re-wraps password slot, MFA cleared, forced re-enrollment when policy requires.
7. **Tokens** — Ed25519-signed access JWTs; opaque refresh tokens stored hashed and rotated on each use.
8. **Session revocation** — credential, role, username, MFA, and recovery-completion events revoke all refresh sessions for the affected user.

### Non-goals

- Silent administrator MFA or password reset
- Email or SMS as a login OTP factor (email is recovery-only)
- Custom client-held identity signing keys
- Guarantee that a host operator cannot edit auth rows via direct database access

### Client-side data encryption

See **[ADR-002](002-E2EE.md)** for the full design.

Sensitive payloads may be encrypted in the browser before upload. Keys derive from the user password (client KDF, separate from the login hash) and/or WebAuthn PRF vault slots. Password reset restores login only; ciphertext sealed to prior data keys remains unreadable until the client re-wraps data keys.

## Threat model

### Adversary

A host root or DevOps operator who can:

- Read and write GoAuth and application databases (often co-located)
- Read deployed configuration and key files on disk, including Ed25519 JWT signing PEMs

### Assumptions

- Application builds ship via reviewed, immutable CI/CD; root does not substitute malicious binaries
- Client application pipeline is separate and honest
- End-user devices are outside this model

### Security goals

| Goal                                     | Mechanism                                                                                                                   |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Sensitive data not readable from DB/disk | Client-side encryption (password KDF and/or WebAuthn PRF) before data is stored in downstream services                        |
| Standard login and authorization         | Password (Argon2id) + MFA (TOTP, WebAuthn) + server-signed JWTs                                                             |
| Optional account recovery                | Opt-in recovery email; self-serve password reset with MFA proof; self-serve advanced recovery with vault data-recovery slot |

### Acceptable residuals

| Residual                                                                         | Consequence                                                        | Mitigation / rationale                                                                                                          |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- |
| Captured login HTTP replay                                                       | Replayed finish rejected                                           | One-time `challenge_id`; SRP ephemerals per attempt                                                                             |
| Step-up password in JSON body                                                    | Infrequent re-auth sends password over TLS                         | Accepted residual; login itself uses SRP only                                                                                   |
| Auth rebinding — root rewrites `password_hash` and/or WebAuthn credential rows   | Can obtain auth sessions as that `sub`                             | Cannot decrypt application data sealed to the original user password or authenticator PRF secrets (ADR-002)                     |
| Stolen JWT signing PEM                                                           | Can forge access JWTs                                              | Does not decrypt client-encrypted application data                                                                              |
| Stale access JWT after role demotion                                             | Brief window where JWT `role` is outdated                          | Refresh tokens revoked on role change; short `ACCESS_TTL` (accepted residual)                                                   |
| Password policy split by `APP_ENV`                                               | Local accepts weak passwords for developer convenience             | `APP_ENV=production` enforces ≥12 chars plus upper, lower, digit, and symbol; local is length-only (8–128)                      |
| Lost password and all MFA factors, no recovery email                             | Permanent lockout                                                  | Default privacy posture; users opt in to recovery email                                                                         |
| Email account compromise                                                         | Attacker may receive reset or advanced recovery links              | Self-serve reset requires MFA; advanced requires vault slot unlock client-side; short TTLs; rate limits — risk not eliminated   |
| Auth recovery ≠ data recovery                                                    | Password reset does not decrypt client-encrypted data              | Client must re-wrap data keys separately                                                                                        |
| Root / SQL bypass                                                                | Root can edit MFA or `password_hash` directly                      | Ceremony prevents API/UI silent reset, not raw DB access                                                                        |
| Admin social engineering                                                         | MFA can be cleared only via advanced recovery token + vault unlock | Self-serve path; vault slot required; short TTL; offline phrase/passkey unlock remains client-side                              |

## Architecture

```mermaid
flowchart TB
  subgraph clients [Clients]
    SPA[Client application]
    API[Other backends]
  end

  subgraph goauth [GoAuth]
    AuthHandlers[auth handlers]
    TokenMgr[token Manager]
    MFAPkg[mfa package]
    Mailer[mailer SMTP or console]
    Repos[repository interfaces]
  end

  subgraph authdata [Auth database]
    Users[users]
    Refresh[refresh_tokens]
    Challenges[recovery_challenges]
    MFA[mfa tables]
  end

  SPA -->|login recovery API| AuthHandlers
  AuthHandlers --> TokenMgr
  AuthHandlers --> MFAPkg
  AuthHandlers --> Mailer
  AuthHandlers --> Repos
  Repos --> Users
  Repos --> Challenges
  API -->|JWKS| TokenMgr
```

| Component               | Responsibility                                                |
| ----------------------- | ------------------------------------------------------------- |
| `auth handlers`         | HTTP endpoints for login, MFA, recovery, and user management  |
| `token Manager`         | Ed25519 JWT signing; JWKS publication                         |
| `mfa package`           | TOTP, WebAuthn, recovery codes, lockout                       |
| `mailer`                | SMTP or console delivery for recovery emails (no persistence) |
| `repository interfaces` | Persistence abstraction; Ent implementations in `ent_*.go`    |

## Key design choices

| Choice                                       | Pros                                                               | Cons                                                             |
| -------------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------- |
| Optional recovery email                      | Users can recover from single-factor loss                          | Privacy trade-off; email compromise risk                         |
| Self-serve advanced recovery with vault gate | No silent admin reset; data recovery when client unlocks DEK       | Requires vault `recovery_phrase` or `webauthn_prf` slot at begin |
| Self-serve reset requires MFA                | Stolen inbox alone is insufficient                                 | Useless if MFA is also lost (advanced path required)             |
| Hashed recovery email at rest                | DB leak does not expose addresses; begin requires re-entered email | User must supply email on each recovery start                    |
| No email by default                          | Strong username-only privacy                                       | No recovery without opt-in                                       |

## Alternatives considered

| Alternative                        | Verdict                 | Reason                                              |
| ---------------------------------- | ----------------------- | --------------------------------------------------- |
| No recovery (lockout only)         | Rejected as sole option | Optional email recovery added with documented risks |
| Admin MFA reset without user proof | Rejected                | Creates a support backdoor                          |
| Email/SMS login OTP                | Rejected                | Privacy concern; unnecessary for recovery design    |

## Consequences

### Operators

- Set `MFA_ENCRYPTION_KEY` in production.
- Configure `SMTP_*` for recovery email delivery.
- Set `RECOVERY_APP_BASE_URL` for links in recovery emails.
- Understand the recovery vs data-recovery distinction and residuals above.

### Client applications

- Opt-in recovery email UI; password and advanced recovery flows.
- Client-side vault and E2EE field handling per ADR-002; data-key re-wrap after password reset when required.

### Other backends

- Verify JWTs via JWKS; enforce `acr=aal2` where appropriate.
- Store opaque ciphertext for E2E-sealed fields; cannot decrypt.

## References

- [AUTH.md](../AUTH.md) — account states, MFA options, recovery flows
- [ADR-002](002-E2EE.md) — client-side end-to-end encryption
- [README.md](../../README.md) — overview and integration guide
- [API.md](../API.md) — API endpoint reference
- [CONFIGURATION.md](../CONFIGURATION.md) — environment variables
- [`.env.example`](../../.env.example) — annotated environment defaults
