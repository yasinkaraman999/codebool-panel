-- Mail extras (M2): forwarders, autoresponders, webmail, spam settings and
-- DKIM selector rotation state. The root helper renders service files from
-- these rows; the control API never edits Postfix/Dovecot/Rspamd directly.
--
-- Security notes:
-- * No column accepts a plaintext password or a private key. DKIM private keys
--   stay on disk (mode 0600, owner opendkim); only the public key is stored.
-- * Autoresponder bodies and subjects are user text; CHECK constraints reject
--   CR/LF in the subject and cap body length. The helper renders them as Sieve
--   quoted strings, never as a command line.
-- * Forwarders are explicit objects on top of `mail_aliases`; the Postfix
--   alias map unions both tables, so one source may have many destinations.
CREATE TABLE mail_forwarders (
  id           bigserial PRIMARY KEY,
  domain_id    bigint NOT NULL REFERENCES mail_domains(id) ON DELETE CASCADE,
  source_local text NOT NULL
               CHECK (length(source_local) BETWEEN 1 AND 64
                      AND source_local = lower(source_local)
                      AND source_local ~ '^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$'),
  destination  text NOT NULL
               CHECK (length(destination) BETWEEN 3 AND 254
                      AND destination = lower(destination)
                      AND destination ~ '^[a-z0-9._%+-]{1,64}@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'),
  keep_copy    boolean NOT NULL DEFAULT false,
  active       boolean NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE(domain_id, source_local, destination)
);
CREATE INDEX mail_forwarders_domain ON mail_forwarders(domain_id, source_local);
CREATE INDEX mail_forwarders_active ON mail_forwarders(domain_id, source_local)
  WHERE active;

CREATE TABLE mail_autoresponders (
  id            bigserial PRIMARY KEY,
  domain_id     bigint NOT NULL REFERENCES mail_domains(id) ON DELETE CASCADE,
  mailbox_id    bigint NOT NULL UNIQUE REFERENCES mailboxes(id) ON DELETE CASCADE,
  enabled       boolean NOT NULL DEFAULT false,
  subject       text NOT NULL DEFAULT 'Otomatik yanıt'
                CHECK (length(subject) BETWEEN 1 AND 200 AND subject !~ '[\r\n]'),
  body          text NOT NULL DEFAULT 'Şu anda ulaşamıyorum; en kısa sürede döneceğim.'
                CHECK (length(body) BETWEEN 1 AND 8192),
  starts_at     timestamptz,
  ends_at       timestamptz,
  interval_days integer NOT NULL DEFAULT 1 CHECK (interval_days BETWEEN 1 AND 365),
  last_message_id text CHECK (last_message_id IS NULL OR length(last_message_id) <= 300),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  CHECK (ends_at IS NULL OR starts_at IS NULL OR ends_at > starts_at)
);
CREATE INDEX mail_autoresponders_domain ON mail_autoresponders(domain_id);
CREATE INDEX mail_autoresponders_enabled ON mail_autoresponders(domain_id)
  WHERE enabled;

CREATE TABLE mail_webmail_settings (
  id          boolean PRIMARY KEY DEFAULT true CHECK (id),
  enabled     boolean NOT NULL DEFAULT false,
  -- Pinned image: tag + digest. A bare tag is rejected by the helper.
  image       text NOT NULL DEFAULT
              'djmaze/snappymail:v2.38.2.1@sha256:cc053169c76e27d54c3533b002ec9987786ca50bf9265ae318b44d8699f60ec0'
              CHECK (length(image) BETWEEN 10 AND 300 AND image !~ '[\r\n]'),
  listen_port integer NOT NULL DEFAULT 8888 CHECK (listen_port BETWEEN 1024 AND 65535),
  public_port integer NOT NULL DEFAULT 8444 CHECK (public_port BETWEEN 1 AND 65535),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO mail_webmail_settings(id) VALUES (true) ON CONFLICT (id) DO NOTHING;

CREATE TABLE mail_webmail_domains (
  domain_id   bigint PRIMARY KEY REFERENCES mail_domains(id) ON DELETE CASCADE,
  enabled     boolean NOT NULL DEFAULT true,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mail_spam_settings (
  id               boolean PRIMARY KEY DEFAULT true CHECK (id),
  enabled          boolean NOT NULL DEFAULT false,
  spam_threshold   numeric(4,1) NOT NULL DEFAULT 6.0 CHECK (spam_threshold BETWEEN 1 AND 30),
  reject_threshold numeric(4,1) NOT NULL DEFAULT 15.0 CHECK (reject_threshold BETWEEN 2 AND 50),
  greylist         boolean NOT NULL DEFAULT false,
  clamav           boolean NOT NULL DEFAULT false,
  quarantine       boolean NOT NULL DEFAULT true,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  CHECK (reject_threshold > spam_threshold)
);
INSERT INTO mail_spam_settings(id) VALUES (true) ON CONFLICT (id) DO NOTHING;

CREATE TABLE mail_spam_domains (
  domain_id   bigint PRIMARY KEY REFERENCES mail_domains(id) ON DELETE CASCADE,
  enabled     boolean NOT NULL DEFAULT true,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mail_dkim_selectors (
  id           bigserial PRIMARY KEY,
  domain_id    bigint NOT NULL REFERENCES mail_domains(id) ON DELETE CASCADE,
  selector     text NOT NULL
               CHECK (selector ~ '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$'),
  state        text NOT NULL DEFAULT 'staged'
               CHECK (state IN ('staged','published','active','retired','expired')),
  public_key   text NOT NULL DEFAULT ''
               CHECK (length(public_key) <= 2048 AND public_key !~ '[^A-Za-z0-9+/=]'),
  created_at   timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz,
  activated_at timestamptz,
  expires_at   timestamptz,
  UNIQUE(domain_id, selector)
);
CREATE INDEX mail_dkim_selectors_state ON mail_dkim_selectors(state, expires_at);

ALTER TABLE mail_events DROP CONSTRAINT IF EXISTS mail_events_event_check;
ALTER TABLE mail_events ADD CONSTRAINT mail_events_event_check CHECK (event IN
  ('enqueued','duplicate','sent','retry','failed','suppressed','throttled',
   'disabled','settings','test','preference',
   'domain-create','domain-update','domain-delete',
   'mailbox-create','mailbox-update','mailbox-password','mailbox-delete',
   'alias-create','alias-update','alias-delete','service','dkim','sync',
   'forwarder-create','forwarder-update','forwarder-delete',
   'autoresponder-update','autoresponder-delete',
   'webmail-update','spam-update','dkim-rotate','quota'));


-- The root helper runs as `cloudpanel-mail` (peer auth) and must read these
-- rows to render Postfix/Dovecot/Rspamd state. Guarded so a throwaway test DB
-- without the role still migrates.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON mail_forwarders, '
            'mail_autoresponders, mail_webmail_settings, mail_webmail_domains, '
            'mail_spam_settings, mail_spam_domains, mail_dkim_selectors '
            'TO controlapi';
    EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE mail_forwarders_id_seq, '
            'mail_autoresponders_id_seq, mail_dkim_selectors_id_seq '
            'TO controlapi';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cloudpanel-mail') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON mail_forwarders, '
            'mail_autoresponders, mail_webmail_settings, mail_webmail_domains, '
            'mail_spam_settings, mail_spam_domains, mail_dkim_selectors '
            'TO "cloudpanel-mail"';
    EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE mail_forwarders_id_seq, '
            'mail_autoresponders_id_seq, mail_dkim_selectors_id_seq '
            'TO "cloudpanel-mail"';
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES(29);
