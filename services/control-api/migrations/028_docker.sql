-- Docker container management for container-kind sites (M1).
--
-- ``site_docker_state`` is the last known applied container configuration per
-- site (limits, image digest, last apply timestamp). ``site_docker_events`` is
-- the append-only audit trail for every status/start/stop/restart/limits/logs/
-- env request. Neither table stores environment values: the helper returns keys
-- only and the API never persists a secret.
CREATE TABLE IF NOT EXISTS site_docker_state (
  site_id       text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  image_digest  text CHECK (image_digest IS NULL OR length(image_digest) <= 200),
  -- {"memory_mb":256,"cpus":0.5,"pids":64}
  config        jsonb NOT NULL DEFAULT '{}'::jsonb
                CHECK (jsonb_typeof(config) = 'object'
                       AND pg_column_size(config) <= 8192),
  last_apply_at timestamptz,
  last_error    text CHECK (last_error IS NULL OR length(last_error) <= 512),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS site_docker_state_applied
  ON site_docker_state(last_apply_at DESC);

CREATE TABLE IF NOT EXISTS site_docker_events (
  id         bigserial PRIMARY KEY,
  site_id    text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  actor_id   text REFERENCES users(id) ON DELETE SET NULL,
  action     text NOT NULL
             CHECK (action IN ('status','start','stop','restart','limits',
                               'limits_failed','logs','env_read')),
  detail     jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (jsonb_typeof(detail) = 'object'
                    AND pg_column_size(detail) <= 8192),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS site_docker_events_site
  ON site_docker_events(site_id, created_at DESC);
CREATE INDEX IF NOT EXISTS site_docker_events_created
  ON site_docker_events(created_at DESC);

-- The runtime role is created by the deploy script before migrations run on a
-- fresh host. Grant here (guarded) so the Docker tables never depend on a
-- second manual GRANT step while remaining runnable in a throwaway test DB
-- that has no controlapi role.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_docker_state, site_docker_events
      TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE site_docker_events_id_seq TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (28);
