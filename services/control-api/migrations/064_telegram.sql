-- Telegram channel for operator notifications (docs/monitoring.md
-- "Telegram kanalı (2026-12-16)").
--
-- * telegram_settings: chat id, master switch and the per-event switches. The
--   bot token is NOT here: it lives only in /etc/cloudpanel-control/telegram.env
--   (0600, written by the root helper cloudpanel-telegram-secret). CHECKs refuse
--   anything shaped like a bot token in every free-text column.
-- * telegram_outbox: one row per message with a UNIQUE idempotency key, so
--   restarts and overlapping timer runs never send the same event twice; status,
--   attempts and the (redacted) last error form the send log.
SET CONSTRAINTS ALL IMMEDIATE;

CREATE TABLE IF NOT EXISTS telegram_settings (
  id           boolean PRIMARY KEY DEFAULT true CHECK (id),
  enabled      boolean NOT NULL DEFAULT false,
  chat_id      text NOT NULL DEFAULT ''
               CHECK (chat_id = '' OR chat_id ~ '^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$'),
  events       jsonb NOT NULL DEFAULT '{}'::jsonb
               CHECK (jsonb_typeof(events) = 'object' AND pg_column_size(events) <= 1024),
  enabled_at   timestamptz,
  last_test_at timestamptz,
  last_error   text CHECK (last_error IS NULL OR (length(last_error) <= 300
               AND last_error !~ '[0-9]{5,12}:[A-Za-z0-9_-]{30,}')),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
INSERT INTO telegram_settings(id) VALUES (true) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS telegram_outbox (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  idempotency_key text NOT NULL UNIQUE CHECK (idempotency_key ~ '^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}$'),
  event           text NOT NULL CHECK (event ~ '^[a-z][a-z0-9_]{2,30}$'),
  body            text NOT NULL CHECK (length(body) BETWEEN 1 AND 4096
                  AND body !~ '[0-9]{5,12}:[A-Za-z0-9_-]{30,}'),
  status          text NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','sending','sent','failed','cancelled','collapsed')),
  attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error      text CHECK (last_error IS NULL OR (length(last_error) <= 300
                  AND last_error !~ '[0-9]{5,12}:[A-Za-z0-9_-]{30,}')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  claimed_at      timestamptz,
  sent_at         timestamptz
);
CREATE INDEX IF NOT EXISTS telegram_outbox_due ON telegram_outbox(next_attempt_at)
  WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS telegram_outbox_sent ON telegram_outbox(sent_at DESC)
  WHERE status = 'sent';
CREATE INDEX IF NOT EXISTS telegram_outbox_created ON telegram_outbox(created_at DESC);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON telegram_settings, telegram_outbox TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (64)
  ON CONFLICT (version) DO NOTHING;
