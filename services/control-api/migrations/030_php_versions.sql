-- Per-site PHP version selection (7.x - 8.5) on top of the hardening tables.
--
-- The effective version lives on the existing site_php_settings row so the
-- root helper keeps its "database is the source of truth" contract. A switch
-- writes here first, re-renders the pool/master/unit/vhost and only then keeps
-- the new value; a failed health check restores the previous value.
--
-- Idempotent: safe to re-run after a restore.
ALTER TABLE site_php_settings
  ADD COLUMN IF NOT EXISTS php_version text NOT NULL DEFAULT '8.3'
    CHECK (php_version ~ '^[0-9]{1,2}\.[0-9]{1,2}$');
ALTER TABLE site_php_settings
  ADD COLUMN IF NOT EXISTS php_version_previous text
    CHECK (php_version_previous IS NULL
           OR php_version_previous ~ '^[0-9]{1,2}\.[0-9]{1,2}$');
ALTER TABLE site_php_settings
  ADD COLUMN IF NOT EXISTS php_version_updated_at timestamptz NOT NULL DEFAULT now();

-- Immutable audit trail for every accepted/rejected/rolled-back switch. The
-- API also writes a jobs row so the generic operations timeline sees it.
CREATE TABLE IF NOT EXISTS site_php_version_events (
  id           bigserial PRIMARY KEY,
  site_id      text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  actor_id     text REFERENCES users(id) ON DELETE SET NULL,
  from_version text,
  to_version   text NOT NULL,
  status       text NOT NULL
               CHECK (status IN ('succeeded', 'failed', 'rolled_back', 'rejected')),
  detail       jsonb NOT NULL DEFAULT '{}'::jsonb
               CHECK (pg_column_size(detail) <= 4096),
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS site_php_version_events_site
  ON site_php_version_events(site_id, created_at DESC);
CREATE INDEX IF NOT EXISTS site_php_version_events_created
  ON site_php_version_events(created_at DESC);

-- New sites inherit the plan default without touching app.py: the plan
-- snapshot may carry ``php_version`` (or ``php_version_default``). Values are
-- opaque jsonb today, so a missing/unknown value leaves the 8.3 default.
CREATE OR REPLACE FUNCTION site_php_settings_plan_version() RETURNS trigger AS $$
DECLARE
  chosen text;
BEGIN
  IF NEW.php_version IS DISTINCT FROM '8.3' THEN
    RETURN NEW;
  END IF;
  SELECT coalesce(sub.limits->>'php_version', sub.limits->>'php_version_default')
    INTO chosen
    FROM sites s JOIN subscriptions sub ON sub.id = s.subscription_id
   WHERE s.id = NEW.site_id;
  IF chosen IN ('7.1','7.2','7.3','7.4','8.0','8.1','8.2','8.3','8.4','8.5') THEN
    NEW.php_version := chosen;
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS site_php_settings_plan_version ON site_php_settings;
CREATE TRIGGER site_php_settings_plan_version
  BEFORE INSERT ON site_php_settings
  FOR EACH ROW EXECUTE FUNCTION site_php_settings_plan_version();

-- Existing rows created before this migration already inherit the 8.3
-- default; record the moment the version became explicit.
UPDATE site_php_settings
   SET php_version_updated_at = now()
 WHERE php_version_updated_at IS NULL;

INSERT INTO schema_migrations(version) VALUES (30)
ON CONFLICT (version) DO NOTHING;
