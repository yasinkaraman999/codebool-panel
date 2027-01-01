-- Per-domain web rules (ops/cloudpanel-web-rules): IP deny list, password
-- protected directories (sha512-crypt hashes only, never passwords), custom
-- error pages and hotlink protection. The root helper reads this table and
-- renders the domain's nginx vhost; applied_at/last_error mirror the last apply.
CREATE TABLE IF NOT EXISTS domain_web_rules (
  domain_id uuid PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  ip_deny jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(ip_deny) = 'array'),
  protected jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(protected) = 'array'),
  error_pages jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(error_pages) = 'object'),
  hotlink jsonb NOT NULL DEFAULT '{"enabled": false, "allowed": []}'::jsonb
    CHECK (jsonb_typeof(hotlink) = 'object'),
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  applied_at timestamptz,
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 300)
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON domain_web_rules TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (52)
  ON CONFLICT (version) DO NOTHING;
