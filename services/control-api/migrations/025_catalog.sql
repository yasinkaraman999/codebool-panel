-- One-click application catalog (M1).
--
-- catalog_installs is the durable state machine behind POST /catalog/{key}/install.
-- It stores only the validated manifest snapshot (spec), option values (never a
-- secret) and phase progress. Generated secrets, the WordPress administrator
-- password and database passwords are never persisted: the 0600 env file and
-- wp-config.php are the durable copies, and a credential is returned at most
-- once by the request that created it.
--
-- A hard unique index allows one live install per hostname (queued, running or
-- ready); a retry reuses the same row and increments attempt. actor/request is
-- the idempotency key supplied by the UI.
CREATE TABLE IF NOT EXISTS catalog_installs (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  key                text NOT NULL CHECK (key ~ '^[a-z][a-z0-9-]{1,30}$'),
  version            text NOT NULL CHECK (version ~ '^[0-9][0-9A-Za-z.+_-]{0,40}$'),
  domain             citext NOT NULL
                     CHECK (domain::text = lower(domain::text)
                            AND length(domain::text) BETWEEN 3 AND 253
                            AND domain::text ~ '^[a-z0-9](?:[a-z0-9.-]{1,251})[a-z0-9]$'),
  subscription_id    uuid NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  site_id            text REFERENCES sites(id) ON DELETE SET NULL,
  domain_id          uuid REFERENCES domains(id) ON DELETE SET NULL,
  owner_id           text REFERENCES users(id) ON DELETE SET NULL,
  reseller_id        text REFERENCES users(id) ON DELETE SET NULL,
  actor_id           uuid,
  request_id         text,
  plan               text NOT NULL DEFAULT 'micro' CHECK (plan IN ('micro','small')),
  options            jsonb NOT NULL DEFAULT '{}'::jsonb
                     CHECK (jsonb_typeof(options) = 'object' AND pg_column_size(options) <= 8192),
  spec               jsonb NOT NULL
                     CHECK (jsonb_typeof(spec) = 'object' AND pg_column_size(spec) <= 65536),
  status             text NOT NULL DEFAULT 'queued'
                     CHECK (status IN ('queued','running','ready','failed','rolled_back','cancelled')),
  phase              text NOT NULL DEFAULT 'queued'
                     CHECK (phase IN ('queued','site','source','build','deploy',
                                      'database','env','health','ready')),
  progress           smallint NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  site_created       boolean NOT NULL DEFAULT false,
  database_created   boolean NOT NULL DEFAULT false,
  env_written        boolean NOT NULL DEFAULT false,
  health_checked     boolean NOT NULL DEFAULT false,
  attempt            integer NOT NULL DEFAULT 1 CHECK (attempt BETWEEN 1 AND 100),
  detail             jsonb NOT NULL DEFAULT '{}'::jsonb
                     CHECK (jsonb_typeof(detail) = 'object' AND pg_column_size(detail) <= 16384),
  error              text CHECK (error IS NULL OR length(error) <= 500),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  finished_at        timestamptz
);
-- One live install per hostname; a failed row may be retried in place and a
-- second domain never races the same vhost.
CREATE UNIQUE INDEX IF NOT EXISTS catalog_installs_live_domain
  ON catalog_installs(domain) WHERE status IN ('queued','running','ready');
CREATE UNIQUE INDEX IF NOT EXISTS catalog_installs_request
  ON catalog_installs(actor_id, request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS catalog_installs_site
  ON catalog_installs(site_id, created_at DESC) WHERE site_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS catalog_installs_subscription
  ON catalog_installs(subscription_id, created_at DESC);
CREATE INDEX IF NOT EXISTS catalog_installs_status
  ON catalog_installs(status, updated_at DESC);
INSERT INTO schema_migrations(version) VALUES (25) ON CONFLICT DO NOTHING;
