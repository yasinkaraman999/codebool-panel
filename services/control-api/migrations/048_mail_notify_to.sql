-- Alert/notification recipients for the platform mailer. Until now every
-- notification went to mail_settings.from_addr (the sender), so a relay sender
-- such as panel@<domain> never reached the operator's own inbox.
-- Comma-separated addresses, validated by the API (at most 10).
ALTER TABLE mail_preferences
  ADD COLUMN IF NOT EXISTS notify_to text NOT NULL DEFAULT ''
  CHECK (length(notify_to) <= 2600 AND notify_to !~ '[\r\n]');

INSERT INTO schema_migrations(version) VALUES (48)
  ON CONFLICT (version) DO NOTHING;
