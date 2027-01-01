-- mail/imap/smtp/pop.<domain> with a certificate of their own, and the records
-- mail apps look up to set themselves up (mail server helper: names-apply).
-- tls_names: the names whose certificate is ready; written by the helper.
ALTER TABLE mail_domains ADD COLUMN IF NOT EXISTS tls_names text[] NOT NULL DEFAULT '{}';

-- Into the server template too, next to what an operator changed there: a label
-- and type that already exists is left alone.
INSERT INTO dns_template_records(position,label,type,content,priority,ttl,service,enabled)
SELECT seed.* FROM (VALUES
  (51,  'mail',              'A',   '<ip>',                      NULL::integer, 3600, 'mail', true),
  (52,  'imap',              'A',   '<ip>',                      NULL, 3600, 'mail', true),
  (53,  'smtp',              'A',   '<ip>',                      NULL, 3600, 'mail', true),
  (54,  'pop',               'A',   '<ip>',                      NULL, 3600, 'mail', true),
  (55,  'autoconfig',        'A',   '<ip>',                      NULL, 3600, 'mail', true),
  (56,  'autodiscover',      'A',   '<ip>',                      NULL, 3600, 'mail', true),
  (90,  '_imaps._tcp',       'SRV', '1 993 mail.<domain>',       0,    3600, 'mail', true),
  (91,  '_pop3s._tcp',       'SRV', '1 995 mail.<domain>',       10,   3600, 'mail', true),
  (92,  '_submissions._tcp', 'SRV', '1 465 mail.<domain>',       0,    3600, 'mail', true),
  (93,  '_submission._tcp',  'SRV', '1 587 mail.<domain>',       10,   3600, 'mail', true),
  (94,  '_autodiscover._tcp','SRV', '1 443 autodiscover.<domain>', 0,  3600, 'mail', true)
) AS seed(position,label,type,content,priority,ttl,service,enabled)
WHERE NOT EXISTS (SELECT 1 FROM dns_template_records r
                  WHERE r.label = seed.label AND r.type = seed.type);

INSERT INTO schema_migrations(version) VALUES (100)
  ON CONFLICT (version) DO NOTHING;
