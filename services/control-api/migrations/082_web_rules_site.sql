-- Web rules: served folder, URL rewrite rules and rate limit (docs/web-rules.md).
ALTER TABLE domain_web_rules
  -- '' = the project root; '/public' for Laravel
  ADD COLUMN IF NOT EXISTS workdir text NOT NULL DEFAULT ''
    CHECK (workdir = '' OR (workdir ~ '^(/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}){1,5}$')),
  -- as written by the customer; checked and rendered again by the root helper
  ADD COLUMN IF NOT EXISTS rewrite text NOT NULL DEFAULT '' CHECK (octet_length(rewrite) <= 16384),
  -- {rate, burst, per_ip, total, speed_kb}; 0 or missing = no limit
  ADD COLUMN IF NOT EXISTS rate_limit jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(rate_limit) = 'object');

INSERT INTO schema_migrations(version) VALUES (82)
  ON CONFLICT (version) DO NOTHING;
