-- Per-site MariaDB databases (Wave 1: PHP sites only, at most three per site).
-- site_id is text, not uuid: sites.id is text in this schema (001) and a uuid
-- column would be rejected by the foreign key. created_by is audit-only and
-- stays uuid without a foreign key because users.id is text.
-- A hard UNIQUE on name/username deliberately reserves soft-deleted names in
-- this wave; reuse would need a partial unique index and is out of scope.
CREATE TABLE site_databases (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 site_id text NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
 name text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{2,30}$'),
 username text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9-]{2,30}$'),
 charset text NOT NULL DEFAULT 'utf8mb4',
 status text NOT NULL CHECK (status IN ('provisioning','ready','deleting','deleted','failed')),
 created_at timestamptz NOT NULL DEFAULT now(),
 created_by uuid,
 deleted_at timestamptz,
 last_error text
);
CREATE INDEX site_databases_site ON site_databases(site_id);
INSERT INTO schema_migrations(version) VALUES(7);
