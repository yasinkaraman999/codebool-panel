-- Hard per-subscription disk quota (docs/service-plans.md section 6 #4).
--
-- One ext4 project id per subscription: every site home of the subscription
-- (and, for container sites, /opt/cloudpanel-sites/<id> and
-- /opt/cloudpanel-releases/<id>) is tagged with it by the root helper
-- cloudpanel-quota. The hard limit is the plan's max_disk_mb * 1.05; usage and
-- alerts are measured against max_disk_mb itself. Project ids are integers
-- >= 10000, allocated from a sequence and never reused.
CREATE SEQUENCE IF NOT EXISTS subscription_quota_project_seq START 10000 MINVALUE 10000;

ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS quota_project integer;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS quota_applied_at timestamptz;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS quota_error text
  CHECK (quota_error IS NULL OR length(quota_error) <= 300);
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS quota_used_bytes bigint
  CHECK (quota_used_bytes IS NULL OR quota_used_bytes >= 0);
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS quota_measured_at timestamptz;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                  WHERE conname = 'subscriptions_quota_project_key') THEN
    ALTER TABLE subscriptions ADD CONSTRAINT subscriptions_quota_project_key
      UNIQUE (quota_project);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                  WHERE conname = 'subscriptions_quota_project_range') THEN
    ALTER TABLE subscriptions ADD CONSTRAINT subscriptions_quota_project_range
      CHECK (quota_project IS NULL OR quota_project >= 10000);
  END IF;
END $$;

-- Backfill live subscriptions in creation order (deterministic ids); deleted
-- ones keep NULL. Rerunning changes nothing: only NULL rows are touched.
UPDATE subscriptions s
   SET quota_project = nextval('subscription_quota_project_seq')
  FROM (SELECT id FROM subscriptions
         WHERE quota_project IS NULL AND status <> 'deleted'
         ORDER BY created_at, id) o
 WHERE s.id = o.id;

-- Every later INSERT (panel, legacy /sites path, customer flows) gets its id
-- from the column default, so no creation path can forget to allocate one.
ALTER TABLE subscriptions ALTER COLUMN quota_project
  SET DEFAULT nextval('subscription_quota_project_seq');

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT USAGE, SELECT ON SEQUENCE subscription_quota_project_seq TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (50)
  ON CONFLICT (version) DO NOTHING;
