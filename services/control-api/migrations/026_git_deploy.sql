-- Git-based deployments (GitHub/GitLab).
--
-- Secrets are never stored here. ``token_ref``, ``webhook_secret_ref`` and
-- ``deploy_public_key`` are references/metadata only; the token, webhook
-- secret and deploy private key are owner-only files under
-- /var/lib/cloudpanel-control/git-secrets/<site>/ (mode 0600). The webhook
-- token is the URL selector, not the HMAC secret, so it can live in the row.
CREATE TABLE IF NOT EXISTS git_connections (
  id                text PRIMARY KEY,
  site_id           text NOT NULL UNIQUE REFERENCES sites(id) ON DELETE CASCADE,
  created_by        text REFERENCES users(id) ON DELETE SET NULL,
  provider          text NOT NULL CHECK (provider IN ('github','gitlab')),
  repo_url          text NOT NULL CHECK (length(repo_url) BETWEEN 10 AND 300),
  branch            text NOT NULL CHECK (branch ~ '^[A-Za-z0-9][A-Za-z0-9_./-]{0,99}$'),
  auth              text NOT NULL CHECK (auth IN ('none','token','deploy_key')),
  token_ref         text CHECK (token_ref IS NULL OR token_ref = 'token'),
  deploy_public_key text CHECK (deploy_public_key IS NULL OR length(deploy_public_key) <= 512),
  webhook_token     text NOT NULL UNIQUE CHECK (webhook_token ~ '^[A-Za-z0-9_-]{16,64}$'),
  webhook_secret_ref text NOT NULL CHECK (webhook_secret_ref = 'webhook'),
  build_cmd         jsonb NOT NULL DEFAULT '[]'::jsonb
                    CHECK (jsonb_typeof(build_cmd) = 'array' AND pg_column_size(build_cmd) <= 4096),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS git_connections_site ON git_connections(site_id);

CREATE TABLE IF NOT EXISTS git_deployments (
  id              text PRIMARY KEY,
  site_id         text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  connection_id   text REFERENCES git_connections(id) ON DELETE SET NULL,
  release_id      text REFERENCES releases(id) ON DELETE SET NULL,
  job_id          text REFERENCES jobs(id) ON DELETE SET NULL,
  provider        text CHECK (provider IS NULL OR provider IN ('github','gitlab')),
  branch          text NOT NULL,
  ref             text,
  commit_sha      text CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{7,40}$'),
  commit_message  text CHECK (commit_message IS NULL OR length(commit_message) <= 500),
  trigger_kind    text NOT NULL CHECK (trigger_kind IN ('manual','webhook')),
  actor_id        text REFERENCES users(id) ON DELETE SET NULL,
  delivery_id     text CHECK (delivery_id IS NULL OR length(delivery_id) <= 128),
  status          text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued','running','ready','failed')),
  stage           text,
  duration_ms     integer CHECK (duration_ms IS NULL OR duration_ms >= 0),
  logs            text NOT NULL DEFAULT '' CHECK (length(logs) <= 65536),
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);
CREATE INDEX IF NOT EXISTS git_deployments_site
  ON git_deployments(site_id, created_at DESC);
CREATE INDEX IF NOT EXISTS git_deployments_active
  ON git_deployments(site_id) WHERE status IN ('queued','running');

-- One row per provider delivery id per connection; the primary key is the
-- replay/dedupe gate for webhooks.
CREATE TABLE IF NOT EXISTS git_webhook_deliveries (
  connection_id text NOT NULL REFERENCES git_connections(id) ON DELETE CASCADE,
  delivery_id   text NOT NULL CHECK (length(delivery_id) BETWEEN 1 AND 128),
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (connection_id, delivery_id)
);
CREATE INDEX IF NOT EXISTS git_webhook_deliveries_age
  ON git_webhook_deliveries(created_at);

INSERT INTO schema_migrations(version) VALUES (26);
