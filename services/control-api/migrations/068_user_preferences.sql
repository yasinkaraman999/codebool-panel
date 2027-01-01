-- Per-user UI preferences (2026-12-16): theme, language, table page size and
-- landing page. One row per user, created on first PUT /me/preferences; a
-- missing row means "all defaults", so no existing user is touched.
--
-- * theme: 'system' follows the browser's prefers-color-scheme.
-- * language: validated by the API against SUPPORTED_LANGUAGES
--   (preferences_api.py); the column only bounds its shape so adding a
--   language never needs a migration.
-- * landing_page: a page key (e.g. 'domains'); NULL = role default. The API
--   validates the shape; the browser falls back to the dashboard when the key
--   is not visible for the role.
SET CONSTRAINTS ALL IMMEDIATE;

CREATE TABLE IF NOT EXISTS user_preferences (
  user_id      text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  theme        text NOT NULL DEFAULT 'system' CHECK (theme IN ('system','light','dark')),
  language     text NOT NULL DEFAULT 'tr' CHECK (language ~ '^[a-z]{2}(-[A-Z]{2})?$'),
  page_size    integer NOT NULL DEFAULT 25 CHECK (page_size IN (10,25,50,100)),
  landing_page text CHECK (landing_page IS NULL OR landing_page ~ '^[a-z][a-z0-9-]{0,39}$'),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON user_preferences TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (68)
  ON CONFLICT (version) DO NOTHING;
