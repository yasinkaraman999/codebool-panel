-- Automatic protection of the server firewall (docs/firewall.md).
-- cloudpanel-guard reads the settings every minute and writes what it caught.
CREATE TABLE IF NOT EXISTS firewall_settings (
  id         boolean PRIMARY KEY DEFAULT true CHECK (id),
  -- What happens on a site that has no choice of its own.
  mode       text NOT NULL DEFAULT 'observe' CHECK (mode IN ('off', 'observe', 'block')),
  -- Only what differs from firewall_rules.defaults().
  rules      jsonb NOT NULL DEFAULT '{}',
  last_run   timestamptz,
  updated_by text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO firewall_settings DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS firewall_sites (
  domain_id uuid PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  mode      text CHECK (mode IN ('off', 'observe', 'block')),
  rules_off text[] NOT NULL DEFAULT '{}'
);

-- Addresses the automatic protection never touches.
CREATE TABLE IF NOT EXISTS firewall_allow (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  address    cidr NOT NULL UNIQUE,
  note       text NOT NULL DEFAULT '' CHECK (length(note) <= 120),
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- One row per address and penalty period; kept for 30 days.
CREATE TABLE IF NOT EXISTS firewall_findings (
  id         bigserial PRIMARY KEY,
  address    cidr NOT NULL,
  country    text NOT NULL DEFAULT '' CHECK (country ~ '^([A-Z]{2})?$'),
  rule       text NOT NULL,
  domain_id  uuid REFERENCES domains(id) ON DELETE SET NULL,
  hostname   text NOT NULL DEFAULT '',
  detail     jsonb NOT NULL DEFAULT '{}',
  action     text NOT NULL CHECK (action IN ('observed', 'blocked')),
  level      integer NOT NULL CHECK (level >= 1),
  until      timestamptz NOT NULL,
  hits       integer NOT NULL DEFAULT 1,
  last_at    timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  -- The operator said it was a mistake: it does not count for the next penalty.
  released_at timestamptz
);
CREATE INDEX IF NOT EXISTS firewall_findings_created ON firewall_findings(created_at DESC);
CREATE INDEX IF NOT EXISTS firewall_findings_address ON firewall_findings USING gist (address inet_ops);

-- The detector that blocked the address; NULL when a person did.
ALTER TABLE ip_blocks ADD COLUMN IF NOT EXISTS rule text;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT UPDATE ON ip_blocks TO controlapi;
    GRANT SELECT, UPDATE ON firewall_settings, firewall_findings TO controlapi;
    GRANT SELECT, INSERT, UPDATE, DELETE ON firewall_sites, firewall_allow TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (90)
  ON CONFLICT (version) DO NOTHING;
