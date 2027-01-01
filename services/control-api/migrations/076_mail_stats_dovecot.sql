-- Read position of /var/log/dovecot-info.log for cloudpanel-mailstats-job.
--
-- Dovecot writes its session lines (IMAP/POP3 bytes) to its own info log, not to
-- mail.log, so the job follows a second file next to inode/offset_bytes. NULL =
-- not read yet: the first run starts at the beginning of the current file.
-- Nullable columns without a default do not rewrite the table; the previous job
-- version keeps working with them.
ALTER TABLE mail_stats_state ADD COLUMN IF NOT EXISTS dovecot_inode bigint;
ALTER TABLE mail_stats_state ADD COLUMN IF NOT EXISTS dovecot_offset bigint
  CHECK (dovecot_offset IS NULL OR dovecot_offset >= 0);

INSERT INTO schema_migrations(version) VALUES (76) ON CONFLICT (version) DO NOTHING;
