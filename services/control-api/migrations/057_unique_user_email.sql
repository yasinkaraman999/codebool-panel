-- One account per e-mail address (case-insensitive). Password reset, welcome
-- and billing mails are addressed by e-mail, so a shared address would send
-- one person several accounts' links. Existing duplicates keep the address on
-- the oldest account; the newer ones are cleared (each is reported as a
-- NOTICE) and can be given their own address in the panel.
DO $$
DECLARE
  dup record;
BEGIN
  FOR dup IN
    SELECT id, username FROM (
      SELECT id, username,
             row_number() OVER (PARTITION BY lower(email) ORDER BY created_at, id) AS n
      FROM users
      WHERE email IS NOT NULL AND email <> ''
    ) ranked
    WHERE n > 1
  LOOP
    RAISE NOTICE 'users.email cleared on duplicate account %', dup.username;
    UPDATE users SET email = NULL WHERE id = dup.id;
  END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique
  ON users (lower(email)) WHERE email IS NOT NULL AND email <> '';

INSERT INTO schema_migrations(version) VALUES (57);
