-- .NET sites run natively like Node.js and Python sites (docs/dotnet-apps.md),
-- not in a container. Desired state for the root helper cloudpanel-node.
CREATE TABLE IF NOT EXISTS site_dotnet_apps (
  site_id      text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  -- What the project asks for, read from its files at every start; '' = not known yet.
  version      text NOT NULL DEFAULT '' CHECK (version ~ '^([0-9]{1,2}[.][0-9])?$'),
  folder       text NOT NULL DEFAULT '' CHECK (length(folder) <= 260),
  start_auto   boolean NOT NULL DEFAULT true,
  start_kind   text NOT NULL DEFAULT 'dll' CHECK (start_kind IN ('dll', 'exe', 'command')),
  start_value  text NOT NULL DEFAULT 'App.dll' CHECK (length(start_value) BETWEEN 1 AND 1000),
  port         integer NOT NULL UNIQUE CHECK (port BETWEEN 1024 AND 65535),
  memory_mb    integer NOT NULL DEFAULT 512 CHECK (memory_mb BETWEEN 128 AND 16384),
  -- A new site has no program yet: it starts when the owner says so.
  enabled      boolean NOT NULL DEFAULT false,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Same folders as the other sites; no sleeping, no releases.
INSERT INTO site_storage(site_id, path)
  SELECT id, '/home/ks' || left(replace(id, '-', ''), 18) || '/storage' FROM sites
  WHERE kind = 'dotnet' AND id ~ '^[0-9a-f]{8}-'
  ON CONFLICT DO NOTHING;
UPDATE sites SET runtime = 'dotnet', sleep_enabled = false, sleep_state = 'awake', active_release = NULL
  WHERE kind = 'dotnet' AND id ~ '^[0-9a-f]{8}-';
UPDATE domains d SET docroot = '/home/ks' || left(replace(s.id, '-', ''), 18) || '/htdocs/' || d.hostname
  FROM sites s WHERE s.id = d.site_id::text AND s.kind = 'dotnet' AND d.docroot IS NULL AND d.kind <> 'alias'
  AND d.status <> 'deleted';

-- The type of a site can now also be changed to and from .NET.
DO $$
DECLARE name text;
BEGIN
  FOR name IN SELECT conname FROM pg_constraint WHERE conrelid = 'site_type_switches'::regclass AND contype = 'c'
              AND pg_get_constraintdef(oid) LIKE '%_kind%' LOOP
    EXECUTE format('ALTER TABLE site_type_switches DROP CONSTRAINT %I', name);
  END LOOP;
  ALTER TABLE site_type_switches ADD CONSTRAINT site_type_switches_kinds CHECK (
    from_kind IN ('php', 'node', 'python', 'dotnet') AND to_kind IN ('php', 'node', 'python', 'dotnet') AND to_kind <> from_kind);
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_dotnet_apps TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (97)
  ON CONFLICT (version) DO NOTHING;
