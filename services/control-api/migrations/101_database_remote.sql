-- Remote database access (docs/database-remote.md): off by default, per
-- database. Only the listed networks reach the port, and the database's own
-- user may log in from them (db helper: remote-sync).
ALTER TABLE site_databases ADD COLUMN IF NOT EXISTS remote_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS database_remote_hosts (
  id uuid PRIMARY KEY,
  database_id uuid NOT NULL REFERENCES site_databases(id) ON DELETE CASCADE,
  network cidr NOT NULL CHECK (family(network) = 4),
  note text NOT NULL DEFAULT '' CHECK (length(note) <= 60),
  created_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (database_id, network)
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON database_remote_hosts TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (101)
  ON CONFLICT (version) DO NOTHING;
