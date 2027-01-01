-- Version asked for when a site is added (docs/site-type-plan.md). PHP keeps its
-- version in site_php_settings; this column is for types whose settings row is
-- written later by a root helper (Node.js: site_node_apps). NULL = the default.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS runtime_version text;
ALTER TABLE sites DROP CONSTRAINT IF EXISTS sites_runtime_version_check;
ALTER TABLE sites ADD CONSTRAINT sites_runtime_version_check
  CHECK (runtime_version IS NULL OR runtime_version ~ '^[0-9]{1,2}([.][0-9]{1,2})?$');

INSERT INTO schema_migrations(version) VALUES (94)
  ON CONFLICT (version) DO NOTHING;
