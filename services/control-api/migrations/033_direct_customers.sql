-- Plesk-style ownership: a customer may belong to a reseller or directly to
-- the administrator (reseller_id NULL). Non-customers still never have a
-- reseller. Migration 001 enforced "customer <=> reseller"; that constraint
-- was unnamed, so it is found by its definition and replaced.
DO $$
DECLARE
  item record;
BEGIN
  FOR item IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'users'::regclass AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%reseller_id IS NOT NULL%'
  LOOP
    EXECUTE format('ALTER TABLE users DROP CONSTRAINT %I', item.conname);
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_reseller_role_check') THEN
    ALTER TABLE users ADD CONSTRAINT users_reseller_role_check
      CHECK (role = 'customer' OR reseller_id IS NULL);
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (33)
  ON CONFLICT (version) DO NOTHING;
