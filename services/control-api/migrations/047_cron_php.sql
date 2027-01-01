-- PHP CLI cron jobs: a script inside the site's docroot, run as the site user
-- with the site's FPM pool php_admin values (cloudpanel-cron run).
ALTER TABLE site_cron_jobs DROP CONSTRAINT IF EXISTS site_cron_jobs_kind_check;
ALTER TABLE site_cron_jobs ADD CONSTRAINT site_cron_jobs_kind_check
  CHECK (kind IN ('url','command','php'));

INSERT INTO schema_migrations(version) VALUES (47)
  ON CONFLICT (version) DO NOTHING;
