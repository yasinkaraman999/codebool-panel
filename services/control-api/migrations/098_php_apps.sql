-- WordPress or Laravel into the empty folder of a PHP site (docs/php-apps.md).
-- One row per site: the installation that runs, or how the last one ended.
CREATE TABLE IF NOT EXISTS site_php_apps (
  site_id     text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  app         text NOT NULL CHECK (app IN ('wordpress', 'laravel')),
  -- Title, administrator and language of WordPress; never a password.
  options     jsonb NOT NULL DEFAULT '{}',
  -- waiting: the site itself is still being made.
  status      text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'running', 'done', 'failed')),
  database    text NOT NULL DEFAULT '',
  version     text NOT NULL DEFAULT '',
  message     text NOT NULL DEFAULT '' CHECK (length(message) <= 600),
  actor_id    text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

-- It replaces the application catalog.
DROP TABLE IF EXISTS catalog_installs;
UPDATE jobs SET operation = 'install-app' WHERE operation = 'catalog-install';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON site_php_apps TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (98)
  ON CONFLICT (version) DO NOTHING;
