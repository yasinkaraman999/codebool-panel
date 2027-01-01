-- Per-plan resource profile (docs/service-plans.md section 3, 2026-12-16).
--
-- A plan stores its own per-site values instead of only naming a template.
-- Keys (provisioning.PROFILE_KEYS): ram_mb (slice MemoryMax), cpu_percent
-- (CPUQuota), tasks_max, php_max_children, php_memory_limit_mb, upload_max_mb,
-- post_max_mb, request_timeout_s (FPM kills at +5 s), container_ram_mb,
-- container_cpu_millis, reserve_ram_mb, reserve_cpu_millis.
--
-- Backfill is exactly the old fixed profiles (php_hardening_core.PROFILES and
-- provisioning.PROFILES), so a deploy changes no effective limit:
-- micro -> micro, small -> small, anything else (legacy) -> micro.
-- service_plans.profile stays as the template name the values started from.
ALTER TABLE service_plans ADD COLUMN IF NOT EXISTS profile_values jsonb
  CHECK (profile_values IS NULL OR jsonb_typeof(profile_values) = 'object');

UPDATE service_plans
   SET profile_values = CASE
     WHEN coalesce(profile, CASE WHEN key = 'small' THEN 'small' ELSE 'micro' END) = 'small'
     THEN '{"ram_mb":1024,"cpu_percent":50,"tasks_max":64,"php_max_children":8,
            "php_memory_limit_mb":512,"upload_max_mb":16,"post_max_mb":20,
            "request_timeout_s":60,"container_ram_mb":256,"container_cpu_millis":500,
            "reserve_ram_mb":256,"reserve_cpu_millis":500}'::jsonb
     ELSE '{"ram_mb":512,"cpu_percent":25,"tasks_max":32,"php_max_children":4,
            "php_memory_limit_mb":256,"upload_max_mb":8,"post_max_mb":10,
            "request_timeout_s":60,"container_ram_mb":128,"container_cpu_millis":250,
            "reserve_ram_mb":128,"reserve_cpu_millis":250}'::jsonb
   END
 WHERE profile_values IS NULL;

-- Subscription snapshot, same model as subscriptions.limits: a plan edit only
-- reaches it through "Planı eşitle" (sync-plan) or a plan change. Before this
-- migration the profile was read live from the plan, so the snapshot is the
-- plan's current values.
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS profile_values jsonb
  CHECK (profile_values IS NULL OR jsonb_typeof(profile_values) = 'object');

UPDATE subscriptions s
   SET profile_values = p.profile_values
  FROM service_plans p
 WHERE p.key = s.plan_key AND s.profile_values IS NULL;

-- Container ceiling per site (Node/Python/.NET). NULL keeps the old profile
-- default (micro 128 MiB / 250 m, small 256 MiB / 500 m) in the root helpers,
-- so existing containers do not drift. Bounds = cloudpanel-docker limits.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS container_ram_mb integer
  CHECK (container_ram_mb IS NULL OR container_ram_mb BETWEEN 64 AND 4096);
ALTER TABLE sites ADD COLUMN IF NOT EXISTS container_cpu_millis integer
  CHECK (container_cpu_millis IS NULL OR container_cpu_millis BETWEEN 100 AND 4000);

INSERT INTO schema_migrations(version) VALUES (65)
  ON CONFLICT (version) DO NOTHING;
