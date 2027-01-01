-- Customer self-service backups ("Şimdi yedek al" on a site). A customer run
-- is a standalone full backup of one site (its files unit + its databases),
-- stored locally, never part of an incremental chain and never counted by the
-- global retention schedule; the helper keeps the newest three per site.
-- The site is recorded in options->>'site_id'. The original trigger CHECK
-- from 010 was unnamed: find it by definition.
DO $$
DECLARE
  item record;
BEGIN
  FOR item IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'backup_runs'::regclass AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%trigger%'
       AND pg_get_constraintdef(oid) LIKE '%manual%'
  LOOP
    EXECUTE format('ALTER TABLE backup_runs DROP CONSTRAINT %I', item.conname);
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'backup_runs_trigger_check') THEN
    ALTER TABLE backup_runs ADD CONSTRAINT backup_runs_trigger_check
      CHECK (trigger IN ('schedule','manual','customer'));
  END IF;
END $$;

-- Rate limit (3 per site per rolling 24 h) and "one per site" admission.
CREATE INDEX IF NOT EXISTS backup_runs_customer_site
  ON backup_runs ((options->>'site_id'), started_at DESC)
  WHERE trigger = 'customer';

INSERT INTO schema_migrations(version) VALUES (60)
  ON CONFLICT (version) DO NOTHING;
