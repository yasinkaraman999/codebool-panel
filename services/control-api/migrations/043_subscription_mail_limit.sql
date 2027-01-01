-- Per-subscription outgoing mail limit (messages/hour for each of its sites).
-- NULL = server default from /etc/cloudpanel-control/mail-limit.json.
-- Earlier migrations in the same run may leave deferred FK checks pending on
-- subscriptions; ALTER TABLE refuses to run while they are queued.
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS mail_per_hour integer
  CHECK (mail_per_hour IS NULL OR mail_per_hour BETWEEN 1 AND 100000);

INSERT INTO schema_migrations(version) VALUES (43)
  ON CONFLICT (version) DO NOTHING;
