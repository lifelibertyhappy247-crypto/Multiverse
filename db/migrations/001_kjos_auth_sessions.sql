-- KJOS authentication persistence schema.
-- Apply through a controlled migration process; this file does not execute itself.

CREATE TABLE IF NOT EXISTS kjos_sessions (
  token_hash CHAR(64) PRIMARY KEY,
  principal_id TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT NULL,
  CONSTRAINT kjos_sessions_expiry_after_issue CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS kjos_sessions_principal_idx
  ON kjos_sessions (principal_id);

CREATE INDEX IF NOT EXISTS kjos_sessions_expiry_idx
  ON kjos_sessions (expires_at);

CREATE TABLE IF NOT EXISTS kjos_refresh_tokens (
  token_hash CHAR(64) PRIMARY KEY,
  principal_id TEXT NOT NULL,
  family_id TEXT NOT NULL,
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT NULL,
  revoked_at BIGINT NULL,
  CONSTRAINT kjos_refresh_expiry_after_issue CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS kjos_refresh_family_idx
  ON kjos_refresh_tokens (family_id);

CREATE INDEX IF NOT EXISTS kjos_refresh_expiry_idx
  ON kjos_refresh_tokens (expires_at);
