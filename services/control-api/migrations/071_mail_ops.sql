-- Mail operations (2026-12-17, docs/mail-server.md §18):
--
-- * mail_rbl_checks: one row per DNS blocklist check of the server's public
--   addresses (daily timer `cloudpanel-mail-rbl.timer` or the admin
--   "Şimdi kontrol et" button). `results` holds one {ip, zone, name, result,
--   codes} object per lookup; result is listed / clean / refused / error
--   (refused = the list answered 127.255.255.x, never a listing). The API
--   keeps the newest 120 rows. Listings open `mail_rbl_listed` alerts that the
--   same module resolves (ops/cloudpanel-metrics.py does not adopt them).
-- * Single-mailbox restores and queue actions reuse `jobs` / the audit log;
--   the partial index keeps the per-domain mailbox-restore history cheap.
-- Nothing existing changes meaning.
SET CONSTRAINTS ALL IMMEDIATE;

CREATE TABLE IF NOT EXISTS mail_rbl_checks (
  id          bigserial PRIMARY KEY,
  checked_at  timestamptz NOT NULL DEFAULT now(),
  trigger     text NOT NULL DEFAULT 'timer' CHECK (trigger IN ('timer','manual')),
  status      text NOT NULL CHECK (status IN ('clean','listed','partial','error')),
  ips         jsonb NOT NULL DEFAULT '[]'::jsonb,
  results     jsonb NOT NULL DEFAULT '[]'::jsonb,
  listed      integer NOT NULL DEFAULT 0 CHECK (listed >= 0),
  error       text CHECK (error IS NULL OR length(error) <= 64)
);
CREATE INDEX IF NOT EXISTS mail_rbl_checks_checked ON mail_rbl_checks(checked_at DESC);

CREATE INDEX IF NOT EXISTS jobs_restore_mailbox_created
  ON jobs(created_at DESC)
  WHERE operation = 'restore-mailbox';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON mail_rbl_checks TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE mail_rbl_checks_id_seq TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (71) ON CONFLICT (version) DO NOTHING;
