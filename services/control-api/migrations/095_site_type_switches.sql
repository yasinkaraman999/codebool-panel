-- Changing the type of an existing site (docs/site-type-plan.md). The API
-- writes the request, the root helper cloudpanel-site-type carries it out.
CREATE TABLE IF NOT EXISTS site_type_switches (
  id          bigserial PRIMARY KEY,
  site_id     text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  from_kind   text NOT NULL CHECK (from_kind IN ('php', 'node', 'python')),
  to_kind     text NOT NULL CHECK (to_kind IN ('php', 'node', 'python') AND to_kind <> from_kind),
  version     text CHECK (version IS NULL OR version ~ '^[0-9]{1,2}([.][0-9]{1,2})?$'),
  status      text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed')),
  -- What the old type had and the new one cannot use; comes back with it.
  kept        jsonb NOT NULL DEFAULT '{}',
  message     text CHECK (length(message) <= 600),
  actor_id    text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS site_type_switches_running ON site_type_switches(site_id) WHERE status = 'running';
CREATE INDEX IF NOT EXISTS site_type_switches_site ON site_type_switches(site_id, id DESC);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_type_switches TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE site_type_switches_id_seq TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (95)
  ON CONFLICT (version) DO NOTHING;
