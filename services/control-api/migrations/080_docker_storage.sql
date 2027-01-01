-- Persistent folders of Docker applications live in a site's storage directory
-- (docs/docker-apps.md). NULL data_site = the former /var/lib/katman-apps place.

ALTER TABLE docker_apps
  ADD COLUMN data_site text,
  ADD COLUMN data_dir  text CHECK (length(data_dir) <= 200),
  -- {container path: folder below storage}, only the ones the user chose.
  ADD COLUMN folders   jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(folders) = 'object'),
  ADD CHECK (data_site IS NULL OR data_dir IS NOT NULL);

INSERT INTO schema_migrations(version) VALUES (80);
