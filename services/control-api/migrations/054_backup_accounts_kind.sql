-- DR: the always-full site account inventory (accounts.json.zst) is its own
-- artifact kind; without it every run failed recording its artifacts.
ALTER TABLE backup_artifacts DROP CONSTRAINT IF EXISTS backup_artifacts_kind_check;
ALTER TABLE backup_artifacts ADD CONSTRAINT backup_artifacts_kind_check
  CHECK (kind IN ('pg_dump','mariadb','sqlite','tar','json','accounts'));

INSERT INTO schema_migrations(version) VALUES (54)
  ON CONFLICT (version) DO NOTHING;
