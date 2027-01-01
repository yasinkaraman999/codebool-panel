-- Always-running jobs of PHP sites (docs/site-commands.md): queue workers, the
-- Laravel scheduler. Desired state for the root helper cloudpanel-tasks.
CREATE TABLE IF NOT EXISTS site_workers (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id    text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  tool       text NOT NULL CHECK (tool IN ('artisan', 'php')),
  args       text NOT NULL CHECK (length(args) BETWEEN 1 AND 1000),
  folder     text NOT NULL DEFAULT '' CHECK (length(folder) <= 200),
  processes  integer NOT NULL DEFAULT 1 CHECK (processes BETWEEN 1 AND 4),
  enabled    boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS site_workers_site ON site_workers(site_id);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_workers TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (85)
  ON CONFLICT (version) DO NOTHING;
