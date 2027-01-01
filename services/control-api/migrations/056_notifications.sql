-- Configurable notification e-mails (docs/mail.md "E-posta Bildirimleri").
--
-- * notification_types: one on/off switch per e-mail type, for customers and
--   for the operator. Checked when a mail is queued AND again when it is sent.
-- * notification_settings: the tunables of those types (reminder days, quota
--   threshold, daily digest time) and the public panel URL used in links.
--   `since` bounds every state-driven scan, so turning mail on never sends
--   mail about events that happened before this migration.
-- * password_reset_tokens: single-use, hashed (sha256) tokens for "Şifremi
--   unuttum" (30 min) and the welcome set-password link (72 h). The token
--   itself is never stored.
-- * The SMTP password still lives only in /etc/cloudpanel-control/smtp.env
--   (written by the root helper cloudpanel-smtp-secret); nothing here holds it.
SET CONSTRAINTS ALL IMMEDIATE;

CREATE TABLE IF NOT EXISTS notification_settings (
  id                  boolean PRIMARY KEY DEFAULT true CHECK (id),
  panel_url           text NOT NULL DEFAULT ''
                      CHECK (panel_url = '' OR panel_url ~ '^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$'),
  due_reminder_days   integer NOT NULL DEFAULT 3 CHECK (due_reminder_days BETWEEN 1 AND 30),
  quota_threshold_pct integer NOT NULL DEFAULT 90 CHECK (quota_threshold_pct BETWEEN 50 AND 100),
  digest_time         text NOT NULL DEFAULT '08:00'
                      CHECK (digest_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  since               timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);
INSERT INTO notification_settings(id) VALUES (true) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS notification_types (
  key        text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{2,40}$'),
  audience   text NOT NULL CHECK (audience IN ('customer','operator')),
  enabled    boolean NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO notification_types(key, audience, enabled) VALUES
  ('welcome',           'customer', true),
  ('password_reset',    'customer', true),
  ('invoice_new',       'customer', true),
  ('invoice_due',       'customer', true),
  ('payment_received',  'customer', true),
  ('invoice_overdue',   'customer', true),
  ('suspended',         'customer', true),
  ('resumed',           'customer', true),
  ('quota_warning',     'customer', true),
  ('site_alert',        'customer', true),
  ('op_backup',         'operator', true),
  ('op_disk',           'operator', true),
  ('op_critical',       'operator', true),
  ('op_daily_digest',   'operator', true),
  ('op_warning_digest', 'operator', false),
  ('op_new_customer',   'operator', false),
  ('op_payment',        'operator', false)
ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  token_hash text PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  user_id    text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose    text NOT NULL CHECK (purpose IN ('reset','welcome')),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS password_reset_tokens_user ON password_reset_tokens(user_id, created_at DESC);

-- A queued mail whose type was switched off (or whose link expired) before
-- delivery is cancelled, not sent.
ALTER TABLE mail_outbox DROP CONSTRAINT IF EXISTS mail_outbox_status_check;
ALTER TABLE mail_outbox ADD CONSTRAINT mail_outbox_status_check
  CHECK (status IN ('pending','sending','sent','failed','suppressed','cancelled'));

ALTER TABLE mail_events DROP CONSTRAINT IF EXISTS mail_events_event_check;
ALTER TABLE mail_events ADD CONSTRAINT mail_events_event_check CHECK (event IN
  ('enqueued','duplicate','sent','retry','failed','suppressed','throttled',
   'disabled','settings','test','preference',
   'domain-create','domain-update','domain-delete',
   'mailbox-create','mailbox-update','mailbox-password','mailbox-delete',
   'alias-create','alias-update','alias-delete','service','dkim','sync',
   'forwarder-create','forwarder-update','forwarder-delete',
   'autoresponder-update','autoresponder-delete',
   'webmail-update','spam-update','dkim-rotate','quota',
   'cancelled','password-set','password-clear','notification-settings'));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON notification_settings, notification_types,
      password_reset_tokens TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (56)
  ON CONFLICT (version) DO NOTHING;
