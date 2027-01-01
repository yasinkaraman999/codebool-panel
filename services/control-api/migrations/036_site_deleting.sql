-- Domain/subscription deletion removes the runtime (Plesk semantics). The API
-- marks the site 'deleting'; the root site helper only destroys a site in that
-- state. The original CHECK from 002 was unnamed: find it by definition.
DO $$
DECLARE
  item record;
BEGIN
  FOR item IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'sites'::regclass AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%provisioning%'
       AND pg_get_constraintdef(oid) LIKE '%state%'
  LOOP
    EXECUTE format('ALTER TABLE sites DROP CONSTRAINT %I', item.conname);
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sites_state_check') THEN
    ALTER TABLE sites ADD CONSTRAINT sites_state_check
      CHECK (state IN ('pending','provisioning','ready','failed','deleting'));
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (36)
  ON CONFLICT (version) DO NOTHING;
