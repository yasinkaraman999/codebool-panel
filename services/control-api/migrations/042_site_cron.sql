-- Plesk "Zamanlanmış Görevler". The crontab line only carries the job id; the
-- root runner (cloudpanel-cron run <id>) reads the job from here. A PHP site's
-- job calls one of its own URLs through local nginx; a container site's job
-- runs inside its container as the container's non-root user.
CREATE TABLE IF NOT EXISTS site_cron_jobs (
  id               uuid PRIMARY KEY,
  site_id          text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  kind             text NOT NULL CHECK (kind IN ('url','command')),
  schedule         text NOT NULL CHECK (length(schedule) BETWEEN 5 AND 100),
  host             text CHECK (host IS NULL OR length(host) <= 253),
  target           text NOT NULL CHECK (length(target) BETWEEN 1 AND 1000),
  description      text CHECK (description IS NULL OR length(description) <= 200),
  enabled          boolean NOT NULL DEFAULT true,
  created_at       timestamptz NOT NULL DEFAULT now(),
  created_by       text REFERENCES users(id) ON DELETE SET NULL,
  last_run_at      timestamptz,
  last_status      text CHECK (last_status IS NULL OR last_status IN ('ok','failed','timeout','skipped','running')),
  last_exit        integer,
  last_duration_ms integer,
  last_output      text CHECK (last_output IS NULL OR length(last_output) <= 4096)
);
CREATE INDEX IF NOT EXISTS site_cron_jobs_site ON site_cron_jobs(site_id);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_cron_jobs TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (42)
  ON CONFLICT (version) DO NOTHING;
