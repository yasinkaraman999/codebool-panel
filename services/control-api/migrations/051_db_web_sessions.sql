-- Database web UI (Adminer at /dbadmin/) sessions.
--
-- The panel arms a per-database MariaDB account (`kw-<hex>`, db helper
-- web-grant) with a fresh password and hands the browser a one-time token.
-- Adminer redeems the token over loopback (/internal/dbadmin/redeem) within
-- redeem_by; the password is cleared from this row at redemption (or by the
-- sweeper once redeem_by passes), so it never outlives the hand-off. At
-- expires_at the sweeper locks the account (web-revoke) and sets revoked_at.
CREATE TABLE IF NOT EXISTS db_web_sessions (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL UNIQUE CHECK (length(token_hash) = 64),
  site_id uuid NOT NULL,
  database_id uuid NOT NULL,
  db_name text NOT NULL CHECK (db_name ~ '^[a-z][a-z0-9-]{2,30}$'),
  web_user text NOT NULL CHECK (web_user ~ '^kw-[0-9a-f]{16}$'),
  secret text CHECK (secret IS NULL OR length(secret) <= 128),
  created_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  redeem_by timestamptz NOT NULL,
  redeemed_at timestamptz,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS db_web_sessions_open
  ON db_web_sessions (expires_at) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS db_web_sessions_database
  ON db_web_sessions (database_id) WHERE revoked_at IS NULL;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON db_web_sessions TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (51)
  ON CONFLICT (version) DO NOTHING;
