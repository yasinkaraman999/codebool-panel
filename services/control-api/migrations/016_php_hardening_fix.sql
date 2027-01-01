-- PHP hardening follow-up (M1): repair the storage-path seed from 014.
--
-- The original 014 seed concatenated the full 32-hex site id into
-- site_storage.path, but the CHECK on that column requires exactly 18 hex
-- characters (`^/home/ks[0-9a-f]{18}/storage$`), so an upgrade on an install
-- that already had PHP sites would abort the whole migration.
--
-- Fresh installs get the corrected 014. This migration is the forward fix for
-- databases where a bad row was written (for example by a locally patched
-- migration runner). It is idempotent: rows that already match are untouched,
-- and re-running it is a no-op.
UPDATE site_storage
   SET path = '/home/ks' || substr(replace(site_id, '-', ''), 1, 18) || '/storage',
       updated_at = now()
 WHERE site_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   AND path IS DISTINCT FROM
       '/home/ks' || substr(replace(site_id, '-', ''), 1, 18) || '/storage';

INSERT INTO schema_migrations(version) VALUES (16);
