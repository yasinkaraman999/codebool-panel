-- Real disk usage per site, measured by the root site helper (measure-site):
-- home + runtime tree, mail directories of its domains, MariaDB databases.
CREATE TABLE IF NOT EXISTS site_disk (
  site_id      text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  web_bytes    bigint NOT NULL DEFAULT 0 CHECK (web_bytes >= 0),
  mail_bytes   bigint NOT NULL DEFAULT 0 CHECK (mail_bytes >= 0),
  db_bytes     bigint NOT NULL DEFAULT 0 CHECK (db_bytes >= 0),
  total_bytes  bigint NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
  truncated    boolean NOT NULL DEFAULT false,
  measured_at  timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_disk TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (38)
  ON CONFLICT (version) DO NOTHING;
