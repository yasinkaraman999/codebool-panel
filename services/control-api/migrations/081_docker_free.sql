-- Docker: the user's own ports, folders and compose file (docs/docker-apps.md).

ALTER TABLE docker_apps
  -- {container path: {"bind":bool,"ro":bool,"file":bool}}
  ADD COLUMN mount_opts jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(mount_opts) = 'object'),
  -- NULL = no limit of its own; shares what the subscription's pool has left.
  ALTER COLUMN memory_mb DROP NOT NULL,
  ALTER COLUMN cpu_millis DROP NOT NULL;

-- Where a compose project keeps its files. The file itself may hold passwords
-- and stays in /etc/cloudpanel-apps/stacks (root only).
CREATE TABLE docker_stacks (
  subscription_id uuid NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  name            text NOT NULL,
  data_site       text NOT NULL,
  data_dir        text NOT NULL CHECK (length(data_dir) <= 200),
  PRIMARY KEY (subscription_id, name)
);

-- Ports open to the internet: closed until a plan allows some.
UPDATE service_plans SET limits = '{"max_public_ports":0}'::jsonb || limits;
UPDATE subscriptions SET limits = '{"max_public_ports":0}'::jsonb || limits WHERE status <> 'deleted';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON docker_stacks TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (81);
