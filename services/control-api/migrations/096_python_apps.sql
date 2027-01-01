-- Python sites run natively like Node.js sites (docs/python-apps.md), not in a
-- container. Desired state for the root helper cloudpanel-node.
CREATE TABLE IF NOT EXISTS site_python_apps (
  site_id      text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  version      text NOT NULL CHECK (version ~ '^3[.][0-9]{1,2}$'),
  folder       text NOT NULL DEFAULT '' CHECK (length(folder) <= 260),
  -- The panel finds out how the project starts each time it is installed or restarted.
  start_auto   boolean NOT NULL DEFAULT true,
  start_kind   text NOT NULL DEFAULT 'file' CHECK (start_kind IN ('wsgi', 'asgi', 'file', 'command')),
  start_value  text NOT NULL DEFAULT 'app.py' CHECK (length(start_value) BETWEEN 1 AND 1000),
  port         integer NOT NULL UNIQUE CHECK (port BETWEEN 1024 AND 65535),
  workers      integer NOT NULL DEFAULT 1 CHECK (workers BETWEEN 1 AND 8),
  memory_mb    integer NOT NULL DEFAULT 512 CHECK (memory_mb BETWEEN 128 AND 16384),
  static_dir   text NOT NULL DEFAULT '' CHECK (length(static_dir) <= 260),
  media_dir    text NOT NULL DEFAULT '' CHECK (length(media_dir) <= 260),
  enabled      boolean NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Same folders as a PHP or Node.js site; no sleeping, no releases.
INSERT INTO site_storage(site_id, path)
  SELECT id, '/home/ks' || left(replace(id, '-', ''), 18) || '/storage' FROM sites
  WHERE kind = 'python' AND id ~ '^[0-9a-f]{8}-'
  ON CONFLICT DO NOTHING;
UPDATE sites SET runtime = 'python', sleep_enabled = false, sleep_state = 'awake'
  WHERE kind = 'python' AND id ~ '^[0-9a-f]{8}-';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_python_apps TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (96)
  ON CONFLICT (version) DO NOTHING;
