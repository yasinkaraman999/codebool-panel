-- "Docker" as the type of an address (site_type_api.py). The site below it keeps
-- its own type and files; nobody but a Docker application answers the address
-- until the type is changed again.
ALTER TABLE domains ADD COLUMN IF NOT EXISTS docker_mode boolean NOT NULL DEFAULT false;

INSERT INTO schema_migrations(version) VALUES (99)
  ON CONFLICT (version) DO NOTHING;
