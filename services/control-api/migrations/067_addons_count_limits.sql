-- Add-on packages and three new count limits (docs/service-plans.md §10-§13,
-- 2026-12-16).
--
-- * New optional limit keys max_cron, max_ftp_users, max_apps live in the
--   existing limits jsonb: absent/null = unlimited, 0 = not allowed. No plan or
--   subscription row is touched, so every existing subscription stays
--   unlimited for them after deploy.
-- * service_addons: superadmin-defined packages ("+1 site", "+5 GB disk"). limits
--   is a {limit_key: positive int} object added per unit; price/currency are
--   an optional monthly price that recurring invoices add as a line.
-- * subscription_addons: attached packages with a quantity.
-- * subscriptions.addon_limits: the summed contribution of the attached
--   add-ons, rewritten by the API on every attach/detach/edit. Effective limits
--   = limits (+ override) + addon_limits, resolved only in limits_core.py. The
--   default '{}' keeps every existing subscription's effective limits equal to
--   its current limits.
SET CONSTRAINTS ALL IMMEDIATE;

CREATE TABLE IF NOT EXISTS service_addons (
  key        text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9-]{1,40}$'),
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  limits     jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (jsonb_typeof(limits) = 'object' AND pg_column_size(limits) <= 2048),
  price      numeric(14,2) CHECK (price IS NULL OR price >= 0),
  currency   text REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  active     boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (price IS NULL OR currency IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS subscription_addons (
  subscription_id uuid NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  addon_key       text NOT NULL REFERENCES service_addons(key) ON UPDATE CASCADE,
  quantity        integer NOT NULL CHECK (quantity BETWEEN 1 AND 1000),
  created_by      text REFERENCES users(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (subscription_id, addon_key)
);
CREATE INDEX IF NOT EXISTS subscription_addons_addon ON subscription_addons(addon_key);

ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS addon_limits jsonb NOT NULL DEFAULT '{}'::jsonb
  CHECK (jsonb_typeof(addon_limits) = 'object' AND pg_column_size(addon_limits) <= 4096);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON service_addons, subscription_addons TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (67)
  ON CONFLICT (version) DO NOTHING;
