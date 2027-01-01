-- Plesk "Disk alanı" pie: logs and backups inside the site home are reported
-- separately from web content. web_bytes excludes them from now on.
ALTER TABLE site_disk ADD COLUMN IF NOT EXISTS logs_bytes bigint NOT NULL DEFAULT 0
  CHECK (logs_bytes >= 0);
ALTER TABLE site_disk ADD COLUMN IF NOT EXISTS backups_bytes bigint NOT NULL DEFAULT 0
  CHECK (backups_bytes >= 0);

INSERT INTO schema_migrations(version) VALUES (39)
  ON CONFLICT (version) DO NOTHING;
