-- Per-domain mail traffic from /var/log/mail.log (cloudpanel-mailstats-job):
-- smtp_in = bytes delivered to local mailboxes, smtp_out = bytes relayed out
-- for a sender of the domain, imap = IMAP/POP3 session in+out bytes.
CREATE TABLE IF NOT EXISTS mail_stats_hourly (
  domain    text NOT NULL CHECK (length(domain) BETWEEN 3 AND 253),
  hour      timestamptz NOT NULL,
  smtp_in   bigint NOT NULL DEFAULT 0 CHECK (smtp_in >= 0),
  smtp_out  bigint NOT NULL DEFAULT 0 CHECK (smtp_out >= 0),
  imap      bigint NOT NULL DEFAULT 0 CHECK (imap >= 0),
  messages_in  integer NOT NULL DEFAULT 0 CHECK (messages_in >= 0),
  messages_out integer NOT NULL DEFAULT 0 CHECK (messages_out >= 0),
  PRIMARY KEY (domain, hour)
);
CREATE INDEX IF NOT EXISTS mail_stats_hourly_hour ON mail_stats_hourly(hour);
CREATE TABLE IF NOT EXISTS mail_stats_state (
  id      boolean PRIMARY KEY DEFAULT true CHECK (id),
  inode   bigint NOT NULL,
  offset_bytes bigint NOT NULL CHECK (offset_bytes >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT ON mail_stats_hourly TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (44)
  ON CONFLICT (version) DO NOTHING;
