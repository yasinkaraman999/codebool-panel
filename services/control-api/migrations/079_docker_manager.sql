-- Docker manager (docs/docker-apps.md, docs/docker-manager.md).

ALTER TABLE docker_apps
  ADD COLUMN entrypoint jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(entrypoint) = 'array'),
  -- Compose project the application came from.
  ADD COLUMN stack text CHECK (stack ~ '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$');

-- A domain answered by one of the administrator's own containers.
CREATE TABLE docker_proxies (
  domain_id  uuid PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  container  text NOT NULL CHECK (length(container) <= 128),
  host_port  integer NOT NULL CHECK (host_port BETWEEN 1024 AND 65535),
  created_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON docker_proxies TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (79);
