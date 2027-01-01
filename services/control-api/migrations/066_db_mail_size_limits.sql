-- Separate size limits for databases and mail (docs/service-plans.md §9,
-- 2026-12-16).
--
-- Two optional plan limit keys, max_db_mb and max_mail_mb, live in the existing
-- limits jsonb (no schema change, absent/0 = unlimited, so every existing plan
-- and subscription stays unlimited after deploy). This migration only adds the
-- measurement cache and the enforcement state:
--
-- * subscriptions.db_used_bytes / mail_used_bytes: the last measurement (sum of
--   information_schema data_length+index_length over the subscription's
--   registered MariaDB databases; sum of Dovecot quota usage over its
--   mailboxes), written by the 5-minute quota cycle. NULL = never measured.
-- * subscriptions.db_write_locked: the subscription is over max_db_mb * 1.05
--   and its database accounts hold read/delete-only grants.
-- * site_databases.write_locked: per database, set only by the root helper
--   (cloudpanel-db-helper write-lock / write-unlock) after the GRANT/REVOKE ran.
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS db_used_bytes bigint
  CHECK (db_used_bytes IS NULL OR db_used_bytes >= 0);
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS db_measured_at timestamptz;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS mail_used_bytes bigint
  CHECK (mail_used_bytes IS NULL OR mail_used_bytes >= 0);
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS mail_measured_at timestamptz;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS db_write_locked boolean NOT NULL DEFAULT false;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS db_locked_at timestamptz;

ALTER TABLE site_databases ADD COLUMN IF NOT EXISTS write_locked boolean NOT NULL DEFAULT false;

INSERT INTO schema_migrations(version) VALUES (66)
  ON CONFLICT (version) DO NOTHING;
