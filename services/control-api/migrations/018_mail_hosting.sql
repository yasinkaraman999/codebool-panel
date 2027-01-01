-- Mail hosting (M1): domains, mailboxes, aliases, service state and the
-- dev/public runtime settings. The root helper builds Postfix/Dovecot maps from
-- these rows; the API never writes service configuration files.
--
-- NOTE: migration 017 already owns `mail_settings` / `mail_events` for the
-- outbound platform mailer. Those tables are not redefined here. The hosting
-- singleton is `mail_hosting_settings`, and the hosting audit trail reuses
-- `mail_events` by adding nullable domain/actor columns and hosted event names.
-- Dovecot hashes only: `{SHA512-CRYPT}$6$...`; no plaintext column exists.
CREATE TABLE mail_domains (
  id            bigserial PRIMARY KEY,
  site_id       text REFERENCES sites(id) ON DELETE CASCADE,
  domain        text NOT NULL UNIQUE
                CHECK (length(domain) BETWEEN 3 AND 253
                       AND domain = lower(domain)
                       AND domain ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'),
  active        boolean NOT NULL DEFAULT true,
  dkim_selector text NOT NULL DEFAULT 'mail'
                CHECK (dkim_selector ~ '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$'),
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mail_domains_site ON mail_domains(site_id);
CREATE INDEX mail_domains_active ON mail_domains(domain) WHERE active;

CREATE TABLE mailboxes (
  id            bigserial PRIMARY KEY,
  domain_id     bigint NOT NULL REFERENCES mail_domains(id) ON DELETE CASCADE,
  local_part    text NOT NULL
                CHECK (length(local_part) BETWEEN 1 AND 64
                       AND local_part = lower(local_part)
                       AND local_part ~ '^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$'),
  -- Dovecot {SHA512-CRYPT} only. Plaintext is never accepted by the schema.
  password_crypt text NOT NULL
                CHECK (password_crypt ~ '^\{SHA512-CRYPT\}\$6\$[A-Za-z0-9./]{1,32}\$[A-Za-z0-9./]{16,128}$'),
  quota_mb      integer NOT NULL DEFAULT 1024
                CHECK (quota_mb BETWEEN 0 AND 102400),
  active        boolean NOT NULL DEFAULT true,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz,
  UNIQUE(domain_id, local_part)
);
CREATE INDEX mailboxes_domain ON mailboxes(domain_id, local_part);

CREATE TABLE mail_aliases (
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
  active       boolean NOT NULL DEFAULT true,
  UNIQUE(domain_id, source_local, destination)
);
CREATE INDEX mail_aliases_domain ON mail_aliases(domain_id, source_local);

CREATE TABLE mail_hosting_settings (
  id                    boolean PRIMARY KEY DEFAULT true CHECK (id),
  mode                  text NOT NULL DEFAULT 'dev' CHECK (mode IN ('dev','public')),
  bind_address          text NOT NULL DEFAULT '127.0.0.1'
                        CHECK (length(bind_address) BETWEEN 2 AND 45
                               AND bind_address !~ '[\r\n]'),
  relayhost             text NOT NULL DEFAULT ''
                        CHECK (length(relayhost) <= 253 AND relayhost !~ '[\r\n]'),
  relay_port            integer NOT NULL DEFAULT 587 CHECK (relay_port BETWEEN 1 AND 65535),
  relay_tls             text NOT NULL DEFAULT 'starttls'
                        CHECK (relay_tls IN ('starttls','ssl','none')),
  hostname              text NOT NULL DEFAULT 'mail.acmehost.example'
                        CHECK (length(hostname) BETWEEN 3 AND 253 AND hostname !~ '[\r\n]'),
  message_size_limit_mb integer NOT NULL DEFAULT 25
                        CHECK (message_size_limit_mb BETWEEN 1 AND 1024),
  max_connections       integer NOT NULL DEFAULT 50
                        CHECK (max_connections BETWEEN 1 AND 10000),
  updated_at            timestamptz NOT NULL DEFAULT now()
);
INSERT INTO mail_hosting_settings(id, mode, bind_address, relayhost, relay_port,
                                  relay_tls, hostname, message_size_limit_mb,
                                  max_connections)
VALUES (true, 'dev', '127.0.0.1', 'mail.acmehost.example', 587, 'starttls',
        'mail.acmehost.example', 25, 50)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE mail_service_state (
  service    text PRIMARY KEY
             CHECK (service IN ('stack','postfix','dovecot','opendkim')),
  desired    boolean NOT NULL DEFAULT false,
  actual     text NOT NULL DEFAULT 'unknown'
             CHECK (actual IN ('active','inactive','failed','unknown')),
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 300),
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO mail_service_state(service, desired, actual) VALUES
  ('stack', false, 'unknown'),
  ('postfix', false, 'unknown'),
  ('dovecot', false, 'unknown'),
  ('opendkim', false, 'unknown')
ON CONFLICT (service) DO NOTHING;

-- Hosting audit reuses the 017 event table; only nullable links are added.
ALTER TABLE mail_events
  ADD COLUMN IF NOT EXISTS domain_id bigint REFERENCES mail_domains(id) ON DELETE SET NULL;
ALTER TABLE mail_events
  ADD COLUMN IF NOT EXISTS actor_id text REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE mail_events DROP CONSTRAINT IF EXISTS mail_events_event_check;
ALTER TABLE mail_events ADD CONSTRAINT mail_events_event_check CHECK (event IN
  ('enqueued','duplicate','sent','retry','failed','suppressed','throttled',
   'disabled','settings','test','preference',
   'domain-create','domain-update','domain-delete',
   'mailbox-create','mailbox-update','mailbox-password','mailbox-delete',
   'alias-create','alias-update','alias-delete','service','dkim','sync'));
CREATE INDEX IF NOT EXISTS mail_events_domain ON mail_events(domain_id, created_at DESC);

INSERT INTO schema_migrations(version) VALUES(18);
