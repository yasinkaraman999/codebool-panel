-- Redirects and maintenance mode of a site (docs/web-rules.md).
ALTER TABLE domain_web_rules
  -- [{kind: page|prefix|site|404, from, to, code, keep}]
  ADD COLUMN IF NOT EXISTS redirects jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(redirects) = 'array'),
  -- {enabled, title, message, allow_ips}
  ADD COLUMN IF NOT EXISTS maintenance jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(maintenance) = 'object');

INSERT INTO schema_migrations(version) VALUES (84)
  ON CONFLICT (version) DO NOTHING;
