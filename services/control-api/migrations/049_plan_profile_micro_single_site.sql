-- Plan inconsistencies #3 and #1 (docs/service-plans.md section 6).
--
-- #3: the per-site RAM/CPU profile becomes an explicit plan field instead of
-- being derived from the plan key. Existing plans are backfilled with exactly
-- what plan_profile() used to return (key 'small' -> small, anything else ->
-- micro), so their behaviour does not change.
ALTER TABLE service_plans ADD COLUMN IF NOT EXISTS profile text
  CHECK (profile IN ('micro','small'));
UPDATE service_plans SET profile = CASE WHEN key = 'small' THEN 'small' ELSE 'micro' END
  WHERE profile IS NULL;

-- #1: Micro is a single-site plan (max_sites=1, the primary site uses it), so
-- addon and subdomain rights (each opens a separate site) are 0; aliases stay.
-- Idempotent: rerunning changes nothing. max_domains (15) already covers the
-- primary + 5 aliases.
UPDATE service_plans
   SET limits = limits || '{"max_addon":0,"max_subdomains":0}'::jsonb,
       updated_at = now()
 WHERE key = 'micro'
   AND (limits->>'max_addon' IS DISTINCT FROM '0'
        OR limits->>'max_subdomains' IS DISTINCT FROM '0');

-- Subscriptions hold a limits snapshot. Align the Micro ones only when they
-- use no addon/subdomain yet, so no running subscription drops below its usage
-- (the rest stay and can be aligned with "Planı eşitle").
UPDATE subscriptions s
   SET limits = s.limits || '{"max_addon":0,"max_subdomains":0}'::jsonb,
       updated_at = now()
 WHERE s.plan_key = 'micro'
   AND s.status <> 'deleted'
   AND (s.limits->>'max_addon' IS DISTINCT FROM '0'
        OR s.limits->>'max_subdomains' IS DISTINCT FROM '0')
   AND NOT EXISTS (SELECT 1 FROM domains d
                    WHERE d.subscription_id = s.id AND d.status <> 'deleted'
                      AND d.kind IN ('addon','subdomain'));

INSERT INTO schema_migrations(version) VALUES (49)
  ON CONFLICT (version) DO NOTHING;
