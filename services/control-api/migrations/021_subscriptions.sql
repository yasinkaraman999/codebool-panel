-- Subscriptions and domains (M1): the billable object becomes a subscription
-- with a frozen plan snapshot, and every hostname is a row in one `domains`
-- table. A site keeps its runtime identity (`sites.domain` never changes) and
-- only gains a nullable `subscription_id`.
--
-- Decisions that shape this file:
--   * limits are a JSONB snapshot on the subscription; editing a plan never
--     changes a sold subscription (explicit POST /subscriptions/{id}/sync-plan),
--   * aliases share the target runtime, docroot and certificate SAN; they never
--     consume a runtime slot,
--   * mail-only / dns-only subscriptions are real subscriptions with a primary
--     domain whose site_id is NULL,
--   * backfill is 1 site -> 1 subscription + 1 primary domain, preserving the
--     owner and reseller. It is idempotent: re-running the body only fills gaps
--     and never duplicates a subscription.
--
-- All statements except the final schema_migrations insert are idempotent so an
-- operator can re-run the backfill block after a restore without data loss.
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE IF NOT EXISTS service_plans (
  key        text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9-]{1,40}$'),
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  -- {"max_sites":1,"max_domains":15,"max_addon":1,"max_subdomains":2,
  --  "max_aliases":5,"max_disk_mb":512,"max_mailboxes":10,
  --  "max_databases":3,"hosting_kinds":["standard","mail_only","dns_only"]}
  limits     jsonb NOT NULL
             CHECK (jsonb_typeof(limits) = 'object' AND pg_column_size(limits) <= 8192),
  is_default boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS service_plans_one_default
  ON service_plans(is_default) WHERE is_default;

CREATE TABLE IF NOT EXISTS subscriptions (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id     text REFERENCES users(id) ON DELETE SET NULL,
  reseller_id       text REFERENCES users(id) ON DELETE SET NULL,
  plan_key          text NOT NULL REFERENCES service_plans(key) ON UPDATE CASCADE,
  limits            jsonb NOT NULL
                    CHECK (jsonb_typeof(limits) = 'object' AND pg_column_size(limits) <= 8192),
  usage             jsonb NOT NULL DEFAULT '{}'::jsonb
                    CHECK (jsonb_typeof(usage) = 'object' AND pg_column_size(usage) <= 8192),
  hosting_kind      text NOT NULL DEFAULT 'standard'
                    CHECK (hosting_kind IN ('standard','mail_only','dns_only')),
  primary_domain_id uuid,
  status            text NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active','suspended','deleted')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  suspended_at      timestamptz,
  deleted_at        timestamptz,
  CHECK ((status = 'suspended') = (suspended_at IS NOT NULL)),
  CHECK ((status = 'deleted') = (deleted_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS subscriptions_owner
  ON subscriptions(owner_user_id) WHERE status <> 'deleted';
CREATE INDEX IF NOT EXISTS subscriptions_reseller
  ON subscriptions(reseller_id) WHERE status <> 'deleted';
CREATE INDEX IF NOT EXISTS subscriptions_status
  ON subscriptions(status, created_at DESC);

CREATE TABLE IF NOT EXISTS domains (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subscription_id   uuid NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  -- citext gives case-insensitive uniqueness; the CHECK keeps the stored
  -- spelling lower-case and A-label only.
  hostname          citext NOT NULL UNIQUE
                    CHECK (hostname::text = lower(hostname::text)
                           AND length(hostname::text) BETWEEN 3 AND 253
                           AND hostname::text ~
                               '^[a-z0-9](?:[a-z0-9.-]{1,251})[a-z0-9]$'),
  kind              text NOT NULL
                    CHECK (kind IN ('primary','addon','subdomain','alias')),
  parent_domain_id  uuid REFERENCES domains(id) ON DELETE RESTRICT,
  site_id           text REFERENCES sites(id) ON DELETE SET NULL,
  docroot           text CHECK (docroot IS NULL
                                OR (docroot LIKE '/%' AND docroot !~ '\.\.'
                                    AND length(docroot) <= 255)),
  dns_enabled       boolean NOT NULL DEFAULT false,
  mail_enabled      boolean NOT NULL DEFAULT false,
  ssl_enabled       boolean NOT NULL DEFAULT true,
  status            text NOT NULL DEFAULT 'active'
                    CHECK (status IN ('pending','provisioning','active',
                                      'suspended','failed','deleted')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  deleted_at        timestamptz,
  CHECK (status <> 'deleted' OR deleted_at IS NOT NULL),
  CHECK (kind <> 'primary'   OR parent_domain_id IS NULL),
  CHECK (kind <> 'addon'     OR parent_domain_id IS NULL),
  CHECK (kind <> 'subdomain' OR parent_domain_id IS NOT NULL),
  CHECK (kind <> 'alias'     OR parent_domain_id IS NOT NULL)
);
-- Exactly one live primary per subscription.
CREATE UNIQUE INDEX IF NOT EXISTS domains_one_primary
  ON domains(subscription_id) WHERE kind = 'primary' AND status <> 'deleted';
CREATE INDEX IF NOT EXISTS domains_subscription
  ON domains(subscription_id, kind) WHERE status <> 'deleted';
CREATE INDEX IF NOT EXISTS domains_site
  ON domains(site_id) WHERE site_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS domains_parent
  ON domains(parent_domain_id) WHERE parent_domain_id IS NOT NULL;

-- The subscription is written before its primary domain, so the circular
-- reference is deferrable and added after both tables exist.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'subscriptions_primary_domain_fk'
      AND conrelid = 'subscriptions'::regclass
  ) THEN
    ALTER TABLE subscriptions
      ADD CONSTRAINT subscriptions_primary_domain_fk
      FOREIGN KEY (primary_domain_id) REFERENCES domains(id)
      DEFERRABLE INITIALLY DEFERRED;
  END IF;
END $$;

ALTER TABLE sites ADD COLUMN IF NOT EXISTS subscription_id uuid
  REFERENCES subscriptions(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS sites_subscription ON sites(subscription_id);

-- Append-only audit trail. It never holds a secret and never cascades on
-- subscription soft delete; the FK only trims rows for a hard delete.
CREATE TABLE IF NOT EXISTS subscription_events (
  id              bigserial PRIMARY KEY,
  subscription_id uuid REFERENCES subscriptions(id) ON DELETE CASCADE,
  domain_id       uuid REFERENCES domains(id) ON DELETE SET NULL,
  actor_id        text REFERENCES users(id) ON DELETE SET NULL,
  event           text NOT NULL CHECK (event ~ '^[a-z][a-z0-9_.-]{2,60}$'),
  detail          jsonb NOT NULL DEFAULT '{}'::jsonb
                  CHECK (jsonb_typeof(detail) = 'object' AND pg_column_size(detail) <= 4096),
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS subscription_events_sub
  ON subscription_events(subscription_id, created_at DESC);

-- Capacity-derived defaults: one micro runtime fits the 4 GB envelope, small
-- is the multi-runtime envelope. hosting_kinds is a permission list, not a
-- capacity number: a mail-only subscription still consumes a domain slot.
INSERT INTO service_plans(key, name, limits, is_default) VALUES
  ('micro', 'Micro', '{"max_sites":1,"max_domains":15,"max_addon":1,
    "max_subdomains":2,"max_aliases":5,"max_disk_mb":512,
    "max_mailboxes":10,"max_databases":3,
    "hosting_kinds":["standard","mail_only","dns_only"]}'::jsonb, true),
  ('small', 'Small', '{"max_sites":4,"max_domains":25,"max_addon":4,
    "max_subdomains":6,"max_aliases":10,"max_disk_mb":2048,
    "max_mailboxes":50,"max_databases":10,
    "hosting_kinds":["standard","mail_only","dns_only"]}'::jsonb, false),
  -- Seeded so the two non-UUID demonstration sites have a truthful snapshot
  -- after backfill; it is not offered as a sellable default.
  ('legacy', 'Legacy demo', '{"max_sites":10,"max_domains":10,"max_addon":0,
    "max_subdomains":0,"max_aliases":0,"max_disk_mb":0,
    "max_mailboxes":0,"max_databases":0,
    "hosting_kinds":["standard"]}'::jsonb, false)
ON CONFLICT (key) DO NOTHING;

-- 1 site -> 1 subscription + 1 primary domain. Owner and reseller are copied
-- verbatim; legacy demo rows keep NULL owner and use the `legacy` snapshot.
-- A site that already has a live primary is skipped, so the loop is safe to
-- run again.
DO $$
DECLARE
  site   record;
  sub_id uuid;
  dom_id uuid;
  plan   text;
  limits jsonb;
  root   text;
BEGIN
  FOR site IN
    SELECT s.*, u.reseller_id AS owner_reseller
    FROM sites s
    LEFT JOIN users u ON u.id = s.owner_id
    WHERE s.subscription_id IS NULL
  LOOP
    CONTINUE WHEN EXISTS (
      SELECT 1 FROM domains d
      WHERE d.site_id = site.id AND d.kind = 'primary' AND d.status <> 'deleted'
    );
    plan := CASE
      WHEN site.id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN 'legacy'
      WHEN site.profile = 'small' THEN 'small'
      ELSE 'micro'
    END;
    SELECT p.limits INTO limits FROM service_plans p WHERE p.key = plan;
    sub_id := gen_random_uuid();
    INSERT INTO subscriptions(id, owner_user_id, reseller_id, plan_key, limits,
                              usage, hosting_kind, status)
    VALUES (sub_id, site.owner_id, site.owner_reseller, plan, limits,
            '{}'::jsonb, 'standard', 'active');
    root := CASE
      WHEN site.kind = 'php'
        AND site.id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN '/home/ks' || substr(replace(site.id, '-', ''), 1, 18)
             || '/htdocs/' || site.domain
      ELSE NULL
    END;
    INSERT INTO domains(subscription_id, hostname, kind, site_id, docroot,
                        dns_enabled, mail_enabled, ssl_enabled, status)
    VALUES (sub_id, site.domain, 'primary', site.id, root,
            false, false, true, 'active')
    RETURNING id INTO dom_id;
    UPDATE sites SET subscription_id = sub_id WHERE id = site.id;
    UPDATE subscriptions SET primary_domain_id = dom_id WHERE id = sub_id;
  END LOOP;
END $$;

-- Recompute the usage cache with the same shape the API writes. Disk is the
-- sum of measured PHP storage only; `approximate` stays true because docroot,
-- MariaDB and vmail are not measured yet (docs/subscription-domain-model.md).
UPDATE subscriptions sub
SET usage = jsonb_build_object(
      'sites', (SELECT count(*) FROM sites s WHERE s.subscription_id = sub.id),
      'domains', (SELECT count(*) FROM domains d
                  WHERE d.subscription_id = sub.id AND d.status <> 'deleted'),
      'addon', (SELECT count(*) FROM domains d
                WHERE d.subscription_id = sub.id AND d.kind = 'addon'
                  AND d.status <> 'deleted'),
      'subdomains', (SELECT count(*) FROM domains d
                     WHERE d.subscription_id = sub.id AND d.kind = 'subdomain'
                       AND d.status <> 'deleted'),
      'aliases', (SELECT count(*) FROM domains d
                  WHERE d.subscription_id = sub.id AND d.kind = 'alias'
                    AND d.status <> 'deleted'),
      'databases', (SELECT count(*) FROM site_databases sd
                    JOIN sites s ON s.id = sd.site_id
                    WHERE s.subscription_id = sub.id
                      AND sd.status <> 'deleted'),
      'mailboxes', (SELECT count(*) FROM mailboxes mb
                    JOIN mail_domains md ON md.id = mb.domain_id
                    WHERE md.domain IN (
                      SELECT d.hostname::text FROM domains d
                      WHERE d.subscription_id = sub.id AND d.status <> 'deleted'
                    ) AND mb.active),
      'disk_bytes', (SELECT coalesce(sum(st.bytes), 0) FROM site_storage st
                     JOIN sites s ON s.id = st.site_id
                     WHERE s.subscription_id = sub.id),
      'approximate', true),
    updated_at = now();

INSERT INTO schema_migrations(version) VALUES (21);
