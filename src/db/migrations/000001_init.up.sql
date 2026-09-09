-- Column order follows PostgreSQL alignment: fixed-width (8 → 4 → 1 byte) then
-- variable-length (TEXT / BYTEA / JSON).

CREATE TABLE users (
  created_at TIMESTAMP NOT NULL,
  totp_confirmed_at TIMESTAMP NULL,
  mfa_locked_until TIMESTAMP NULL,
  recovery_email_set_at TIMESTAMP NULL,
  totp_last_step BIGINT NULL,
  mfa_failed_count INTEGER NOT NULL DEFAULT 0,
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  id TEXT NOT NULL PRIMARY KEY,
  username TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  srp_salt TEXT NOT NULL,
  srp_verifier TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user'
    CHECK (role IN ('user', 'manager', 'administrator')),
  totp_secret_ciphertext TEXT NULL,
  totp_secret_nonce TEXT NULL,
  totp_pending_ciphertext TEXT NULL,
  totp_pending_nonce TEXT NULL,
  recovery_email_hash TEXT NULL,
  e2ee_name TEXT NULL
);

CREATE UNIQUE INDEX user_username ON users (username);

-- Opaque refresh tokens only; access JWTs are stateless and not stored.
CREATE TABLE refresh_tokens (
  expires_at TIMESTAMP NOT NULL,
  revoked_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL,
  id TEXT NOT NULL PRIMARY KEY,
  token_hash TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  auth_amr TEXT NOT NULL DEFAULT 'pwd',
  auth_acr TEXT NOT NULL DEFAULT 'aal1'
);

CREATE UNIQUE INDEX refreshtoken_token_hash ON refresh_tokens (token_hash);
CREATE INDEX refreshtoken_user_id ON refresh_tokens (user_id);

CREATE TABLE mfa_recovery_codes (
  used_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL,
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL
);

CREATE UNIQUE INDEX mfarecoverycode_user_hash ON mfa_recovery_codes (user_id, code_hash);
CREATE INDEX mfarecoverycode_user_id ON mfa_recovery_codes (user_id);

CREATE TABLE webauthn_credentials (
  sign_count BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
  backup_state BOOLEAN NOT NULL DEFAULT FALSE,
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  attestation_type TEXT NOT NULL,
  transport TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  credential_id BYTEA NOT NULL,
  public_key BYTEA NOT NULL,
  aaguid BYTEA NOT NULL DEFAULT ''::bytea
);

CREATE UNIQUE INDEX webauthncredential_credential_id ON webauthn_credentials (credential_id);
CREATE INDEX webauthncredential_user_id ON webauthn_credentials (user_id);

CREATE TABLE webauthn_sessions (
  expires_at TIMESTAMP NOT NULL,
  created_at TIMESTAMP NOT NULL,
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  session_data BYTEA NOT NULL
);

CREATE INDEX webauthnsession_user_id ON webauthn_sessions (user_id);
CREATE INDEX webauthnsession_expires_at ON webauthn_sessions (expires_at);

CREATE TABLE recovery_challenges (
  expires_at TIMESTAMP NOT NULL,
  used_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL,
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  kind TEXT NOT NULL
    CHECK (kind IN ('password_reset', 'advanced')),
  secret_hash TEXT NOT NULL
);

CREATE INDEX recoverychallenge_user_id ON recovery_challenges (user_id);
CREATE INDEX recoverychallenge_expires_at ON recovery_challenges (expires_at);

CREATE TABLE e2ee_vault_slots (
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  slot_type TEXT NOT NULL
    CHECK (slot_type IN ('password', 'recovery_phrase', 'webauthn_prf')),
  salt TEXT NOT NULL,
  wrap_blob TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  credential_id BYTEA NULL,
  CHECK (
    (slot_type = 'webauthn_prf' AND credential_id IS NOT NULL)
    OR (slot_type <> 'webauthn_prf' AND credential_id IS NULL)
  )
);

CREATE INDEX e2ee_vault_slots_user_id ON e2ee_vault_slots (user_id);

CREATE UNIQUE INDEX e2ee_vault_slots_user_password
  ON e2ee_vault_slots (user_id)
  WHERE slot_type = 'password';

CREATE UNIQUE INDEX e2ee_vault_slots_user_credential
  ON e2ee_vault_slots (user_id, credential_id)
  WHERE slot_type = 'webauthn_prf';
