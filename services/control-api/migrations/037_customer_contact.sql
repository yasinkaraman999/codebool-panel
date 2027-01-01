-- Plesk-style customer card: optional contact details and a soft-delete
-- marker. A deleted customer keeps its row (jobs, releases and audit rows
-- reference users without ON DELETE), but it is disabled, renamed so the
-- username is free again, and hidden from every list.
ALTER TABLE users ADD COLUMN IF NOT EXISTS contact_name text
  CHECK (contact_name IS NULL OR length(contact_name) <= 120);
ALTER TABLE users ADD COLUMN IF NOT EXISTS company text
  CHECK (company IS NULL OR length(company) <= 120);
ALTER TABLE users ADD COLUMN IF NOT EXISTS email text
  CHECK (email IS NULL OR length(email) <= 254);
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone text
  CHECK (phone IS NULL OR length(phone) <= 40);
ALTER TABLE users ADD COLUMN IF NOT EXISTS note text
  CHECK (note IS NULL OR length(note) <= 1000);
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at timestamptz;

INSERT INTO schema_migrations(version) VALUES (37)
  ON CONFLICT (version) DO NOTHING;
