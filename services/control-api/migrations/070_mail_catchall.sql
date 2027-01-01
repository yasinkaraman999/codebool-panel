-- Catch-all per mail domain (docs/mail-server.md §17.1, 2026-12-17).
--
-- * mail_domains.catchall_mailbox_id: NULL = off (default, every existing
--   domain keeps rejecting unknown recipients with 550). Otherwise unknown
--   local parts of the domain are delivered to this mailbox.
-- * The target is always a mailbox of the *same* domain: the API refuses any
--   other id and the Postfix map query (cloudpanel-mail-helper) joins
--   m.domain_id = d.id and m.active, so a foreign or stale id can never route
--   mail anywhere. There is no external target, so a catch-all is never a relay.
-- * Deleting the mailbox turns the catch-all off (ON DELETE SET NULL).
-- * Grants: both roles already hold table-level privileges on mail_domains.
ALTER TABLE mail_domains
  ADD COLUMN IF NOT EXISTS catchall_mailbox_id bigint
  REFERENCES mailboxes(id) ON DELETE SET NULL;

INSERT INTO schema_migrations(version) VALUES (70)
  ON CONFLICT (version) DO NOTHING;
