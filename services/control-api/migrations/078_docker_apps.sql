-- Docker applications inside a subscription (docs/docker-apps.md).
-- Environment values are never stored here, only their names.

CREATE TABLE docker_app_networks (
  subscription_id uuid PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
  net_index       integer NOT NULL UNIQUE CHECK (net_index BETWEEN 1 AND 4094)
);

CREATE TABLE docker_apps (
  id              uuid PRIMARY KEY,
  subscription_id uuid NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  name            text NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$'),
  image           text NOT NULL CHECK (length(image) <= 255),
  command         jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(command) = 'array'),
  env_keys        jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(env_keys) = 'array'),
  -- [{"container":5678,"host":30001,"proto":"tcp","public":false}]
  ports           jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(ports) = 'array'),
  -- ["/data", ...] container paths
  volumes         jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(volumes) = 'array'),
  memory_mb       integer NOT NULL CHECK (memory_mb BETWEEN 64 AND 16384),
  cpu_millis      integer NOT NULL CHECK (cpu_millis BETWEEN 100 AND 8000),
  restart_policy  text NOT NULL DEFAULT 'unless-stopped'
                  CHECK (restart_policy IN ('unless-stopped','on-failure','no')),
  domain_id       uuid REFERENCES domains(id) ON DELETE SET NULL,
  web_port        integer CHECK (web_port BETWEEN 1 AND 65535),
  state           text NOT NULL DEFAULT 'deploying'
                  CHECK (state IN ('deploying','ready','failed','removing')),
  desired         text NOT NULL DEFAULT 'running' CHECK (desired IN ('running','stopped')),
  detail          text,
  -- What the last deployment found: digest, exposed ports, automatic volumes.
  image_info      jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- Settings to return to when a new deployment is rolled back.
  previous        jsonb,
  template        text,
  created_by      text REFERENCES users(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (subscription_id, name),
  CHECK (domain_id IS NULL OR web_port IS NOT NULL)
);
CREATE UNIQUE INDEX docker_apps_domain ON docker_apps(domain_id) WHERE domain_id IS NOT NULL;

-- Absent limits mean "unlimited"; free images need a number, so existing plans
-- and subscriptions start with 3 applications and a 1 GB Docker memory pool.
UPDATE service_plans SET limits = '{"max_containers":3,"max_docker_ram_mb":1024}'::jsonb || limits;
UPDATE subscriptions SET limits = '{"max_containers":3,"max_docker_ram_mb":1024}'::jsonb || limits
 WHERE status <> 'deleted';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON docker_apps, docker_app_networks TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (78);
