# API reference

HTTP API for GoAuth. All paths are prefixed with `/api/v1/auth`.

For integrating token verification in your services, see [README.md](../README.md#integrating-your-application). For authentication flows and MFA, see [AUTH.md](AUTH.md).

## Auth column

| Value                         | Meaning                                              |
| ----------------------------- | ---------------------------------------------------- |
| —                             | No authentication required                           |
| Bearer access                 | Valid access JWT in `Authorization: Bearer` header   |
| Bearer (AAL2 if MFA)          | Access JWT; AAL2 required when MFA is enrolled       |
| Bearer + MFA proof            | Access JWT plus MFA proof in request body            |
| Bearer + password             | Access JWT plus current password in request body     |
| Bearer + step-up              | Access JWT plus password or MFA proof in body        |
| MFA challenge JWT             | Pre-MFA `mfa_token` from login finish                |
| Bearer or MFA JWT             | Either access JWT or MFA challenge JWT               |
| refresh body                  | Opaque refresh token in request body                 |
| administrator                 | Access JWT with `administrator` role                 |
| administrator, manager        | Access JWT with `administrator` or `manager` role    |

## Health and JWKS

| Method | Path                                 | Auth | Purpose                               |
| ------ | ------------------------------------ | ---- | ------------------------------------- |
| `GET`  | `/api/v1/auth/health`                | —    | Liveness check                        |
| `GET`  | `/api/v1/auth/.well-known/jwks.json` | —    | Public keys for token verification    |

## Login (SRP)

| Method | Path                           | Auth | Purpose                                                                                 |
| ------ | ------------------------------ | ---- | --------------------------------------------------------------------------------------- |
| `GET`  | `/api/v1/auth/login/challenge` | —    | Issue one-time login challenge (`challenge_id`, `expires_at`)                           |
| `POST` | `/api/v1/auth/login/begin`     | —    | SRP begin; returns `srp_salt` and `server_public` (`B`)                                 |
| `POST` | `/api/v1/auth/login/finish`    | —    | SRP finish; returns tokens or MFA challenge (`mfa_required`, `mfa_enrollment_required`) |

## MFA

| Method   | Path                                         | Auth                          | Purpose                                                       |
| -------- | -------------------------------------------- | ----------------------------- | ------------------------------------------------------------- |
| `POST`   | `/api/v1/auth/mfa/verify`                    | MFA challenge JWT             | Complete login with TOTP or recovery code                     |
| `POST`   | `/api/v1/auth/mfa/totp/begin`                | Bearer or MFA JWT             | Start TOTP enrollment (MFA proof required if already enabled) |
| `POST`   | `/api/v1/auth/mfa/totp/confirm`              | Bearer or MFA JWT             | Confirm TOTP enrollment                                       |
| `DELETE` | `/api/v1/auth/mfa/totp`                      | Bearer + MFA proof            | Disable TOTP                                                  |
| `POST`   | `/api/v1/auth/mfa/webauthn/register/begin`   | Bearer or MFA JWT             | Register a passkey (repeat to add backup keys)                |
| `POST`   | `/api/v1/auth/mfa/webauthn/login/begin`      | Bearer or MFA JWT             | Passkey login or step-up ceremony begin                       |
| `GET`    | `/api/v1/auth/mfa/webauthn/credentials`      | Bearer                        | List passkeys                                                 |
| `DELETE` | `/api/v1/auth/mfa/webauthn/credentials/{id}` | Bearer + MFA proof            | Remove a passkey (own credentials only)                       |
| `POST`   | `/api/v1/auth/mfa/recovery/generate`         | Bearer + password + MFA proof | Generate recovery codes (invalidates previous unused codes)   |
| `DELETE` | `/api/v1/auth/mfa/recovery`                  | Bearer + MFA proof            | Clear all unused recovery codes                               |

## Recovery

| Method   | Path                                            | Auth              | Purpose                                                                      |
| -------- | ----------------------------------------------- | ----------------- | ---------------------------------------------------------------------------- |
| `PUT`    | `/api/v1/auth/recovery/email`                   | Bearer + password | Set or change recovery email (Argon2id hash at rest)                         |
| `DELETE` | `/api/v1/auth/recovery/email`                   | Bearer + password | Remove recovery email                                                        |
| `POST`   | `/api/v1/auth/recovery/password/begin`          | —                 | Start password reset (generic response)                                      |
| `POST`   | `/api/v1/auth/recovery/password/complete`       | —                 | Complete password reset with token, MFA proof, and new password              |
| `POST`   | `/api/v1/auth/recovery/password/webauthn/begin` | —                 | WebAuthn ceremony for password reset completion                              |
| `POST`   | `/api/v1/auth/recovery/advanced/begin`          | —                 | Begin advanced recovery when vault has data-recovery slot (generic response) |
| `POST`   | `/api/v1/auth/recovery/advanced/context`        | —                 | Vault slots and recovery methods for an advanced recovery token              |
| `POST`   | `/api/v1/auth/recovery/advanced/webauthn/begin` | —                 | WebAuthn ceremony for vault passkey recovery (PRF-linked credentials only)   |
| `POST`   | `/api/v1/auth/recovery/advanced/complete`       | —                 | Set password, re-wrap password slot, clear MFA (may trigger MFA enrollment)  |

## Session

| Method  | Path                      | Auth                 | Purpose                                             |
| ------- | ------------------------- | -------------------- | --------------------------------------------------- |
| `POST`  | `/api/v1/auth/refresh`    | refresh body         | Rotate refresh token and return tokens              |
| `POST`  | `/api/v1/auth/logout`     | refresh body         | Revoke a refresh token                              |
| `POST`  | `/api/v1/auth/password`   | Bearer (AAL2 if MFA) | Change password; returns new tokens                 |
| `GET`   | `/api/v1/auth/me`         | Bearer access        | Current user info and e2ee status                   |
| `PATCH` | `/api/v1/auth/me`         | Bearer (AAL2 if MFA) | Self-edit: optional username/password, e2ee fields  |

## E2EE vault

| Method   | Path                                 | Auth              | Purpose                                      |
| -------- | ------------------------------------ | ----------------- | -------------------------------------------- |
| `POST`   | `/api/v1/auth/me/vault/initialize`   | Bearer + password | Initialize E2EE vault with one or more slots |
| `POST`   | `/api/v1/auth/me/vault/slots`        | Bearer + step-up  | Add a vault slot                             |
| `PUT`    | `/api/v1/auth/me/vault/slots/{id}`   | Bearer + step-up  | Update slot wrap material                    |
| `DELETE` | `/api/v1/auth/me/vault/slots/{id}`   | Bearer + step-up  | Delete a vault slot (not the last one)       |

## Admin

| Method   | Path                        | Auth                   | Purpose                                                        |
| -------- | --------------------------- | ---------------------- | -------------------------------------------------------------- |
| `POST`   | `/api/v1/auth/register`     | administrator          | Create a user (role optional, default user); returns user JSON |
| `GET`    | `/api/v1/auth/users`        | administrator, manager | List users (pagination, filter, search)                        |
| `PATCH`  | `/api/v1/auth/users/{id}`   | administrator          | Change user role and/or username                               |
| `DELETE` | `/api/v1/auth/users/{id}`   | administrator          | Delete a user                                                  |
