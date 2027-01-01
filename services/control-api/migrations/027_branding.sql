-- White-label branding: one global brand plus one optional brand per reseller.
--
-- Text columns are plain text, never HTML: the panel escapes every value and
-- the API refuses markup characters, so no custom CSS/HTML is stored here.
-- Binary assets live outside the database under CONTROL_BRAND_ROOT
-- (/var/lib/cloudpanel-control/brand); only passive image formats are
-- accepted and the row keeps the sha256 that names the content-addressed file.
-- Deleting an asset is ref-checked by the API, which also removes the file once
-- no row references the same sha256 anymore.
CREATE TABLE IF NOT EXISTS brand_assets (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scope         text NOT NULL CHECK (scope IN ('global','reseller')),
  reseller_id   text REFERENCES users(id) ON DELETE CASCADE,
  filename      text NOT NULL CHECK (length(filename) BETWEEN 1 AND 120
                                     AND filename !~ '[/\\]'),
  mime          text NOT NULL CHECK (mime IN ('image/png','image/jpeg','image/webp')),
  size          integer NOT NULL CHECK (size BETWEEN 1 AND 524288),
  width         integer NOT NULL CHECK (width BETWEEN 1 AND 4096),
  height        integer NOT NULL CHECK (height BETWEEN 1 AND 4096),
  sha256        text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  stored_path   text NOT NULL CHECK (stored_path ~ '^[0-9a-f]{64}\.(png|jpg|webp)$'),
  created_by    text REFERENCES users(id) ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CHECK ((scope = 'global' AND reseller_id IS NULL)
      OR (scope = 'reseller' AND reseller_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS brand_assets_scope
  ON brand_assets(scope, reseller_id, created_at DESC);
CREATE INDEX IF NOT EXISTS brand_assets_sha ON brand_assets(sha256);

CREATE TABLE IF NOT EXISTS branding (
  id               bigserial PRIMARY KEY,
  scope            text NOT NULL CHECK (scope IN ('global','reseller')),
  reseller_id      text REFERENCES users(id) ON DELETE CASCADE,
  brand_name       text NOT NULL DEFAULT 'Katman Kontrol Paneli'
                   CHECK (length(brand_name) BETWEEN 1 AND 60
                          AND brand_name !~ '[<>]'),
  primary_color    text NOT NULL DEFAULT '#2472df'
                   CHECK (primary_color ~ '^#[0-9a-f]{6}$'),
  accent_color     text NOT NULL DEFAULT '#2f8f74'
                   CHECK (accent_color ~ '^#[0-9a-f]{6}$'),
  logo_asset_id    uuid REFERENCES brand_assets(id) ON DELETE SET NULL,
  favicon_asset_id uuid REFERENCES brand_assets(id) ON DELETE SET NULL,
  login_title      text NOT NULL DEFAULT 'Her şey yerli yerinde.'
                   CHECK (length(login_title) BETWEEN 1 AND 120
                          AND login_title !~ '[<>]'),
  login_subtitle   text NOT NULL DEFAULT ''
                   CHECK (length(login_subtitle) <= 240
                          AND login_subtitle !~ '[<>]'),
  footer_text      text NOT NULL DEFAULT ''
                   CHECK (length(footer_text) <= 160
                          AND footer_text !~ '[<>]'),
  support_email    text CHECK (support_email IS NULL OR (
                     length(support_email) <= 254
                     AND support_email ~ '^[^@\s<>]{1,64}@[^@\s<>]{1,190}\.[A-Za-z]{2,24}$')),
  updated_by       text REFERENCES users(id) ON DELETE SET NULL,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  CHECK ((scope = 'global' AND reseller_id IS NULL)
      OR (scope = 'reseller' AND reseller_id IS NOT NULL))
);
-- One row per scope. Partial indexes express "global is unique with a NULL
-- reseller" without relying on NULLS NOT DISTINCT (PostgreSQL 15+ only).
CREATE UNIQUE INDEX IF NOT EXISTS branding_global_unique
  ON branding(scope) WHERE reseller_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS branding_reseller_unique
  ON branding(reseller_id) WHERE reseller_id IS NOT NULL;

-- Audit trail for branding writes. Kept separate from auth_events (which is
-- identity-only) and from subscription_events (tenant-scoped). The API records
-- who changed which scope and which fields; values are not duplicated here.
CREATE TABLE IF NOT EXISTS branding_events (
  id          bigserial PRIMARY KEY,
  scope       text NOT NULL CHECK (scope IN ('global','reseller')),
  reseller_id text,
  actor_id    text,
  event       text NOT NULL CHECK (event ~ '^[a-z][a-z0-9_.-]{2,60}$'),
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb
              CHECK (jsonb_typeof(detail) = 'object'
                     AND pg_column_size(detail) <= 4096),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS branding_events_created
  ON branding_events(created_at DESC);
CREATE INDEX IF NOT EXISTS branding_events_scope
  ON branding_events(scope, reseller_id, created_at DESC);

INSERT INTO branding(scope, brand_name, primary_color, accent_color,
                     login_title, login_subtitle, footer_text)
VALUES ('global', 'Katman Kontrol Paneli', '#2472df', '#2f8f74',
        'Her şey yerli yerinde.',
        'Sitelerinize ve ekibinize açılan kişisel çalışma alanınıza giriş yapın.',
        'Katman Kontrol Paneli')
ON CONFLICT DO NOTHING;

-- The runtime role is created by the deploy script before migrations run on a
-- fresh host. Grant here (guarded) so the branding tables never depend on a
-- second manual GRANT step while remaining runnable in a throwaway test DB
-- that has no controlapi role.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON branding, brand_assets, branding_events
      TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE branding_id_seq, branding_events_id_seq
      TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (27);
