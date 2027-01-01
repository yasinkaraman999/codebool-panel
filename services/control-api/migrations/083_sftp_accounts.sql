-- SFTP accounts of PHP sites (docs/sftp.md). Desired state for the root helper
-- cloudpanel-sftp; passwords are stored as SHA-512-crypt hashes only.
CREATE TABLE IF NOT EXISTS sftp_accounts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id       text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  name          text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9]{0,15}_[a-z0-9]{2,12}$'),
  password_hash text CHECK (password_hash LIKE '$6$%'),
  public_keys   jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(public_keys) = 'array'),
  allow_from    jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(allow_from) = 'array'),
  enabled       boolean NOT NULL DEFAULT true,
  expires_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz,
  last_login_ip text
);
CREATE INDEX IF NOT EXISTS sftp_accounts_site ON sftp_accounts(site_id);

-- Closed until a plan or subscription allows some. The key existed before the
-- feature did, so an old "unlimited" (null) was never a decision.
UPDATE service_plans SET limits = limits || '{"max_ftp_users":0}'::jsonb
  WHERE limits->>'max_ftp_users' IS NULL;
UPDATE subscriptions SET limits = limits || '{"max_ftp_users":0}'::jsonb
  WHERE limits->>'max_ftp_users' IS NULL AND status <> 'deleted';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON sftp_accounts TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (83)
  ON CONFLICT (version) DO NOTHING;
