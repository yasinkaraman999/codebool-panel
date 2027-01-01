-- Reuse of soft-deleted database names.
--
-- Migration 007 made name/username UNIQUE across every row, which reserved a
-- name forever after a delete. Replace those constraints with partial unique
-- indexes over live rows only (status <> 'deleted'). Deleted rows keep their
-- audit trail and a new row may take the same name/account.
--
-- Safe on a live database: only policies are replaced, no row is touched and
-- no data is copied. The old UNIQUE constraints are the backing indexes for
-- 007's guarantees, so they are dropped first; the replacement indexes are
-- built on a table that holds at most three live databases per site, a brief
-- write lock. IF EXISTS/IF NOT EXISTS keep a retried apply idempotent.
ALTER TABLE site_databases DROP CONSTRAINT IF EXISTS site_databases_name_key;
ALTER TABLE site_databases DROP CONSTRAINT IF EXISTS site_databases_username_key;
CREATE UNIQUE INDEX IF NOT EXISTS site_databases_name_live
 ON site_databases(name) WHERE status <> 'deleted';
CREATE UNIQUE INDEX IF NOT EXISTS site_databases_username_live
 ON site_databases(username) WHERE status <> 'deleted';
INSERT INTO schema_migrations(version) VALUES(8);
