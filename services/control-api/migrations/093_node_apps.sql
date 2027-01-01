-- Node.js sites run natively under PM2 (docs/node-apps.md), not in a container.
-- Desired state for the root helper cloudpanel-node. Environment variables are
-- not here: they hold secrets and live in /etc/katman-node (root only).
CREATE TABLE IF NOT EXISTS site_node_apps (
  site_id         text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  node_major      integer NOT NULL CHECK (node_major BETWEEN 18 AND 99),
  folder          text NOT NULL DEFAULT '' CHECK (length(folder) <= 260),
  start_kind      text NOT NULL DEFAULT 'script' CHECK (start_kind IN ('script', 'file', 'command')),
  start_value     text NOT NULL DEFAULT 'start' CHECK (length(start_value) BETWEEN 1 AND 1000),
  package_manager text NOT NULL DEFAULT 'npm' CHECK (package_manager IN ('npm', 'yarn', 'pnpm')),
  port            integer NOT NULL UNIQUE CHECK (port BETWEEN 1024 AND 65535),
  instances       integer NOT NULL DEFAULT 1 CHECK (instances BETWEEN 1 AND 8),
  memory_mb       integer NOT NULL DEFAULT 512 CHECK (memory_mb BETWEEN 128 AND 16384),
  enabled         boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

-- Same folders as a PHP site: htdocs/<domain> and storage. A Node.js site no
-- longer sleeps and has no releases to go back to.
INSERT INTO site_storage(site_id, path)
  SELECT id, '/home/ks' || left(replace(id, '-', ''), 18) || '/storage' FROM sites
  WHERE kind = 'node' AND id ~ '^[0-9a-f]{8}-'
  ON CONFLICT DO NOTHING;
UPDATE sites SET runtime = 'node', sleep_enabled = false, sleep_state = 'awake'
  WHERE kind = 'node' AND id ~ '^[0-9a-f]{8}-';

-- Node.js drivers reach MariaDB over TCP, and the server keeps 127.0.0.1 and
-- localhost apart (skip-name-resolve).
ALTER TABLE site_databases DROP CONSTRAINT IF EXISTS site_databases_account_host_check;
ALTER TABLE site_databases ADD CONSTRAINT site_databases_account_host_check
  CHECK (account_host IN ('localhost', '127.0.0.1')
         OR account_host ~ '^172\.30\.0\.(1[0-9]|[2-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|250)$');

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_node_apps TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (93)
  ON CONFLICT (version) DO NOTHING;
