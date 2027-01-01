-- Hostname reuse after a soft delete (Phase 3 fix).
--
-- 021 declared `domains.hostname citext NOT NULL UNIQUE`, so a deleted domain
-- or subscription forever reserved its hostname: the row is kept for audit but
-- the hard UNIQUE rejected a new live row with the same name. The live
-- authority is now a partial unique index that ignores `status = 'deleted'`.
-- Deleted rows stay in place for audit and can never collide with a new live
-- row; a second *live* row for the same hostname still fails.
--
-- Runtime rows are deliberately untouched. A deleted standard subscription or
-- addon keeps its detached `sites` row (the operator can remove it with
-- `clpctl site:delete`), so a hostname whose runtime is still reserved is
-- still rejected by the sites.domain reservation check.
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_hostname_key;

CREATE UNIQUE INDEX IF NOT EXISTS domains_hostname_live
  ON domains(hostname) WHERE status <> 'deleted';

INSERT INTO schema_migrations(version) VALUES (22);
