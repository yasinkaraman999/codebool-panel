-- The product brand is Codebool (branding_api.BRAND_DEFAULTS). Migration 027
-- still seeded 'Katman Kontrol Paneli', so a fresh install showed the old
-- name. Only an untouched old default is renamed; an operator's own choice stays.
ALTER TABLE branding ALTER COLUMN brand_name SET DEFAULT 'Codebool';
UPDATE branding SET brand_name = 'Codebool'
 WHERE scope = 'global' AND brand_name = 'Katman Kontrol Paneli';
UPDATE branding SET footer_text = 'Codebool'
 WHERE scope = 'global' AND footer_text = 'Katman Kontrol Paneli';
INSERT INTO schema_migrations(version) VALUES (59)
