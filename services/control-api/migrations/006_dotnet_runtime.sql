-- Widen sites.kind to allow the dotnet runtime; php/node/python rows stay valid
-- and unknown kinds are still rejected. The constraint swap is re-runnable
-- (DROP CONSTRAINT IF EXISTS then ADD), but the file as a whole is not: the
-- trailing schema_migrations insert fails on a duplicate version, so apply once.
ALTER TABLE sites DROP CONSTRAINT IF EXISTS sites_kind_check;
ALTER TABLE sites ADD CONSTRAINT sites_kind_check CHECK(kind IN ('php','node','python','dotnet'));
INSERT INTO schema_migrations(version) VALUES(6);
