-- When an alert became due for the notification channels (e-mail, Telegram).
--
-- The channels used to look only at opened_at, so an open alert that rose from
-- warning to critical was never announced, and an alert written late (spooled
-- during a PostgreSQL outage, original opened_at kept) fell out of their
-- 15-minute window. The metrics exporter sets this column when it writes a new
-- alert or an escalation. NULL (every existing row) = opened_at alone decides.
-- A nullable column without a default does not rewrite the table.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS notify_due_at timestamptz;

INSERT INTO schema_migrations(version) VALUES (74) ON CONFLICT (version) DO NOTHING;
