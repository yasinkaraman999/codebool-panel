-- Plans a reseller may attach to subscriptions (superadmin chooses). No rows =
-- every plan except the hidden 'legacy' plan; 'legacy' is never a reseller plan.
CREATE TABLE IF NOT EXISTS reseller_plans (
  reseller_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan_key    text NOT NULL REFERENCES service_plans(key) ON UPDATE CASCADE ON DELETE CASCADE,
  PRIMARY KEY (reseller_id, plan_key)
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON reseller_plans TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (58)
