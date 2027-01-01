-- WordPress toolkit (M1): per-site detection/state, stored scans and an
-- operation audit trail. The API is the writer; the root helper never touches
-- PostgreSQL, so a compromised helper cannot rewrite its own history.
--
-- site_wordpress is one row per site (site_id is the runtime identity) and the
-- domain_id is the primary domain the tab was opened on. It stores no secret:
-- wp-config.php remains the only durable copy of the database password, and the
-- one-shot administrator password is never persisted.
--
-- wp_scan_results is append-only; the newest row is the UI's "last scan" and
-- site_wordpress.last_scan keeps a bounded summary for fast list rendering.
-- wp_operations records every mutating attempt, including dry-runs and refused
-- requests, so a failed update is visible.
CREATE TABLE IF NOT EXISTS site_wordpress (
  site_id     text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE
              CHECK (length(site_id) BETWEEN 1 AND 64),
  domain_id   uuid REFERENCES domains(id) ON DELETE SET NULL,
  detected    boolean NOT NULL DEFAULT false,
  version     text CHECK (version IS NULL OR version ~ '^[0-9]+\.[0-9]+(\.[0-9]+)?$'),
  locale      text CHECK (locale IS NULL OR locale ~ '^[a-z]{2,3}(_[A-Z]{2})?$'),
  last_scan   jsonb CHECK (last_scan IS NULL OR
                (jsonb_typeof(last_scan) = 'object' AND pg_column_size(last_scan) <= 16384)),
  admin_url   text CHECK (admin_url IS NULL OR
                (admin_url LIKE 'https://%' AND length(admin_url) <= 300)),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS site_wordpress_domain
  ON site_wordpress(domain_id) WHERE domain_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS site_wordpress_detected
  ON site_wordpress(detected, updated_at DESC);

CREATE TABLE IF NOT EXISTS wp_scan_results (
  id         bigserial PRIMARY KEY,
  site_id    text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  domain_id  uuid REFERENCES domains(id) ON DELETE SET NULL,
  score      integer NOT NULL CHECK (score BETWEEN 0 AND 100),
  findings   jsonb NOT NULL
             CHECK (jsonb_typeof(findings) = 'array' AND pg_column_size(findings) <= 262144),
  summary    jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (jsonb_typeof(summary) = 'object' AND pg_column_size(summary) <= 32768),
  created_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS wp_scan_results_site
  ON wp_scan_results(site_id, created_at DESC);
CREATE INDEX IF NOT EXISTS wp_scan_results_domain
  ON wp_scan_results(domain_id, created_at DESC);

CREATE TABLE IF NOT EXISTS wp_operations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id     text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  domain_id   uuid REFERENCES domains(id) ON DELETE SET NULL,
  type        text NOT NULL CHECK (type IN
                ('install','update','scan','backup','restore','clone-staging')),
  status      text NOT NULL CHECK (status IN
                ('running','ok','failed','rolled_back','busy','refused')),
  dry_run     boolean NOT NULL DEFAULT false,
  log_tail    text CHECK (log_tail IS NULL OR length(log_tail) <= 4096),
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb
              CHECK (jsonb_typeof(detail) = 'object' AND pg_column_size(detail) <= 16384),
  -- users.id is text in this schema (see 001_identity), so a uuid column
  -- would reject the foreign key at migration time.
  created_by  text REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS wp_operations_site
  ON wp_operations(site_id, created_at DESC);
CREATE INDEX IF NOT EXISTS wp_operations_type
  ON wp_operations(type, status, created_at DESC);

INSERT INTO schema_migrations(version) VALUES (24);
