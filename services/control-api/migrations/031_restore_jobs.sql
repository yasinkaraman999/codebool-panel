-- Granular restore keeps its durable job in the existing `jobs` table (the
-- same timeline the UI already polls), so this migration adds only the derived
-- per-site manifest index the API needs to answer "which runs contain this
-- site?" without reading a root-only backup file in the web process.
--
-- Coverage is derived at run commit from manifest trees (`sites.tar.zst` and
-- any future tree artifact). `truncated` records that the manifest's per-tree
-- file list hit its safety cap, so a byte/file count may be an undercount.
CREATE TABLE IF NOT EXISTS backup_site_coverage (
  run_id    uuid NOT NULL REFERENCES backup_runs(id) ON DELETE CASCADE,
  site_id   text NOT NULL,
  artifact  text NOT NULL CHECK (artifact ~ '^[a-z0-9][a-z0-9.-]{0,80}$'),
  files     integer NOT NULL DEFAULT 0 CHECK (files >= 0),
  bytes     bigint NOT NULL DEFAULT 0 CHECK (bytes >= 0),
  truncated boolean NOT NULL DEFAULT false,
  PRIMARY KEY (run_id, site_id, artifact)
);
CREATE INDEX IF NOT EXISTS backup_site_coverage_site
  ON backup_site_coverage(site_id, run_id);

-- Restore history is a bounded projection of jobs; this partial index keeps
-- the site history query cheap without changing the jobs table.
CREATE INDEX IF NOT EXISTS jobs_restore_site_created
  ON jobs(site_id, created_at DESC)
  WHERE operation IN ('restore-site', 'restore-file', 'restore-db', 'backup-pull');

INSERT INTO schema_migrations(version) VALUES (31)
  ON CONFLICT (version) DO NOTHING;

-- The web process only reads the derived index; the root helper writes it as
-- the database owner. Grant conditionally because a migration may run before
-- the controlapi role is created in a fresh lab.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    EXECUTE 'GRANT SELECT ON backup_site_coverage TO controlapi';
  END IF;
END
$$;
