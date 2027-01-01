-- Platform mailer (M1). Outbound relay only: the control plane never listens
-- on :25 and never hosts per-site mailboxes.
--
-- The SMTP password is NOT stored here. It lives in
-- /etc/cloudpanel-control/smtp.env (mode 0600, owner controlapi) and is read at
-- send time. A CHECK constraint rejects password-like material in every
-- settings column, and the API rejects unknown fields, so no code path can
-- persist a secret. Apply once; the version insert fails on re-apply.
CREATE TABLE mail_settings (
  id          boolean PRIMARY KEY DEFAULT true CHECK (id),
  host        text NOT NULL DEFAULT '' CHECK (length(host) <= 253 AND host !~ '[\r\n]'),
  port        integer NOT NULL DEFAULT 587 CHECK (port BETWEEN 1 AND 65535),
  mode        text NOT NULL DEFAULT 'starttls'
              CHECK (mode IN ('starttls','ssl','plain')),
  username    text NOT NULL DEFAULT '' CHECK (length(username) <= 254 AND username !~ '[\r\n]'),
  from_addr   text NOT NULL DEFAULT '' CHECK (length(from_addr) <= 254 AND from_addr !~ '[\r\n]'),
  from_name   text NOT NULL DEFAULT 'CloudPanel'
              CHECK (length(from_name) <= 120 AND from_name !~ '[\r\n]'),
  reply_to    text NOT NULL DEFAULT '' CHECK (length(reply_to) <= 254 AND reply_to !~ '[\r\n]'),
  enabled     boolean NOT NULL DEFAULT false,
  tls_verify  boolean NOT NULL DEFAULT true,
  last_test_at timestamptz,
  last_error  text CHECK (last_error IS NULL OR length(last_error) <= 300),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT mail_settings_no_secret CHECK (
    (host || username || from_addr || from_name || reply_to)
    !~* '(password|passwd|smtp_pass)[[:space:]]*[=:]|BEGIN [A-Z ]*PRIVATE KEY'
  )
);
INSERT INTO mail_settings(id) VALUES (true) ON CONFLICT DO NOTHING;

CREATE TABLE mail_preferences (
  id                     boolean PRIMARY KEY DEFAULT true CHECK (id),
  critical               boolean NOT NULL DEFAULT true,
  warning_digest         boolean NOT NULL DEFAULT true,
  backup                 boolean NOT NULL DEFAULT true,
  waf                    boolean NOT NULL DEFAULT true,
  digest_interval_minutes integer NOT NULL DEFAULT 60
                         CHECK (digest_interval_minutes BETWEEN 15 AND 1440),
  digest_last_at         timestamptz
);
INSERT INTO mail_preferences(id) VALUES (true) ON CONFLICT DO NOTHING;

CREATE TABLE mail_outbox (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  "to"            text NOT NULL CHECK (length("to") BETWEEN 3 AND 254 AND "to" !~ '[\r\n]'),
  cc              text[] NOT NULL DEFAULT '{}'
                  CHECK (array_length(cc, 1) IS NULL OR array_length(cc, 1) <= 10),
  subject         text NOT NULL CHECK (length(subject) BETWEEN 1 AND 200 AND subject !~ '[\r\n]'),
  body_text       text NOT NULL CHECK (length(body_text) <= 524288),
  body_html       text CHECK (body_html IS NULL OR length(body_html) <= 1048576),
  template        text CHECK (template IS NULL OR template ~ '^[a-z][a-z0-9_]{2,40}$'),
  payload_json    jsonb NOT NULL DEFAULT '{}'::jsonb
                  CHECK (pg_column_size(payload_json) <= 8192),
  status          text NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','sending','sent','failed','suppressed')),
  attempts        integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 10),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  claimed_at      timestamptz,
  last_error      text CHECK (last_error IS NULL OR length(last_error) <= 300),
  idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}$'),
  created_at      timestamptz NOT NULL DEFAULT now(),
  sent_at         timestamptz,
  CHECK ((status = 'sent') = (sent_at IS NOT NULL))
);
-- Idempotency is a database guarantee, not a caller convention.
CREATE UNIQUE INDEX mail_outbox_idempotency ON mail_outbox(idempotency_key);
CREATE INDEX mail_outbox_due ON mail_outbox(next_attempt_at, created_at)
  WHERE status = 'pending';
CREATE INDEX mail_outbox_status_created ON mail_outbox(status, created_at DESC);
CREATE INDEX mail_outbox_sent ON mail_outbox(sent_at DESC) WHERE status = 'sent';

CREATE TABLE mail_events (
  id         bigserial PRIMARY KEY,
  outbox_id  uuid REFERENCES mail_outbox(id) ON DELETE CASCADE,
  event      text NOT NULL CHECK (event IN
             ('enqueued','duplicate','sent','retry','failed','suppressed',
              'throttled','disabled','settings','test','preference')),
  detail     jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (pg_column_size(detail) <= 4096),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mail_events_created ON mail_events(created_at DESC);
CREATE INDEX mail_events_outbox ON mail_events(outbox_id, created_at DESC);
-- Rate limiting counts successful sends in a rolling window.
CREATE INDEX mail_events_sent ON mail_events(created_at DESC) WHERE event = 'sent';

-- Addresses that must never receive platform mail (bounces, abuse, opt-out).
CREATE TABLE mail_suppression (
  email      text PRIMARY KEY CHECK (length(email) BETWEEN 3 AND 254
                                     AND email = lower(email) AND email !~ '[\r\n]'),
  reason     text NOT NULL DEFAULT 'manual' CHECK (length(reason) <= 200),
  created_by text REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO schema_migrations(version) VALUES(17);
