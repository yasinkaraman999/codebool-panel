-- Expiring links to one file (docs/files-manager.md). Only the token hash is kept.
CREATE TABLE IF NOT EXISTS file_shares (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash       text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  domain_id        uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  area             text NOT NULL CHECK (area IN ('docroot','storage','release')),
  path             text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  max_downloads    integer CHECK (max_downloads BETWEEN 1 AND 10000),
  downloads        integer NOT NULL DEFAULT 0 CHECK (downloads >= 0),
  created_by       text REFERENCES users(id) ON DELETE CASCADE,
  created_at       timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  last_download_at timestamptz
);
CREATE INDEX IF NOT EXISTS file_shares_domain ON file_shares(domain_id, created_at DESC);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON file_shares TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (88)
  ON CONFLICT (version) DO NOTHING;
