-- Server-wide DNS template (Plesk "DNS Template"): rendered into the builtin
-- zone of every new primary/addon domain, and on demand ("apply to all" /
-- "reset to template"). Placeholders: <domain> <ip> <ipv6> <mailhost>
-- <selector> <dkim>. service='mail' rows are used only when the domain has
-- mail. Rows never contain NS/SOA (owned by the zone).
CREATE TABLE IF NOT EXISTS dns_template_records (
  id         bigserial PRIMARY KEY,
  position   integer NOT NULL DEFAULT 0,
  label      text NOT NULL CHECK (length(label) BETWEEN 1 AND 200 AND label !~ '[\s]'),
  type       text NOT NULL CHECK (type IN ('A','AAAA','CNAME','MX','TXT','CAA','SRV')),
  content    text NOT NULL CHECK (length(content) BETWEEN 1 AND 2048 AND content !~ '[\r\n]'),
  priority   integer CHECK (priority IS NULL OR priority BETWEEN 0 AND 65535),
  ttl        integer NOT NULL DEFAULT 3600 CHECK (ttl BETWEEN 60 AND 604800),
  service    text NOT NULL DEFAULT 'web' CHECK (service IN ('web','mail')),
  enabled    boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO dns_template_records(position,label,type,content,priority,ttl,service,enabled)
SELECT * FROM (VALUES
  (10, '@',                     'A',     '<ip>',                      NULL::integer, 3600, 'web',  true),
  (20, 'www',                   'CNAME', '<domain>',                  NULL, 3600, 'web',  true),
  (30, '@',                     'CAA',   '0 issue "letsencrypt.org"', NULL, 3600, 'web',  false),
  (40, '@',                     'MX',    '<mailhost>',                10,   3600, 'mail', true),
  (50, 'webmail',               'A',     '<ip>',                      NULL, 3600, 'mail', true),
  (60, '@',                     'TXT',   'v=spf1 mx a ~all',          NULL, 3600, 'mail', true),
  (70, '<selector>._domainkey', 'TXT',   'v=DKIM1; k=rsa; p=<dkim>',  NULL, 3600, 'mail', true),
  (80, '_dmarc',                'TXT',   'v=DMARC1; p=quarantine',    NULL, 3600, 'mail', true)
) AS seed
WHERE NOT EXISTS (SELECT 1 FROM dns_template_records);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON dns_template_records TO controlapi';
    EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE dns_template_records_id_seq TO controlapi';
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (35)
  ON CONFLICT (version) DO NOTHING;
