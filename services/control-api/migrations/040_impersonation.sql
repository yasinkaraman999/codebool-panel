-- "Müşteri olarak oturum aç": a short-lived session of the customer that
-- remembers which operator opened it. The operator's own session is left
-- untouched and is restored when the impersonation ends.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS impersonator_id text
  REFERENCES users(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS sessions_impersonator ON sessions(impersonator_id)
  WHERE impersonator_id IS NOT NULL;

INSERT INTO schema_migrations(version) VALUES (40)
  ON CONFLICT (version) DO NOTHING;
