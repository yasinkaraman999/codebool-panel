-- Where sites and Docker applications connect to (docs/firewall.md, "Dışarı çıkış").
-- Written every minute by the root job cloudpanel-outbound; read by the panel.
-- owner: site:<site id> | app:<docker app id> | box:<container name>
CREATE TABLE IF NOT EXISTS outbound_daily (
  day      date NOT NULL DEFAULT current_date,
  owner    text NOT NULL,
  -- 0.0.0.0 port 0: everything over the daily limit of one owner, together.
  address  inet NOT NULL,
  port     integer NOT NULL,
  proto    text NOT NULL,
  country  text NOT NULL DEFAULT '' CHECK (country ~ '^([A-Z]{2})?$'),
  name     text NOT NULL DEFAULT '',
  tries    bigint NOT NULL DEFAULT 0,
  refused  bigint NOT NULL DEFAULT 0,
  bytes    bigint NOT NULL DEFAULT 0,
  first_at timestamptz NOT NULL DEFAULT now(),
  last_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (day, owner, address, port, proto)
);
CREATE INDEX IF NOT EXISTS outbound_daily_owner ON outbound_daily(owner, day);

-- Something that deserves a look; one row per owner, rule and destination.
CREATE TABLE IF NOT EXISTS outbound_findings (
  id          bigserial PRIMARY KEY,
  owner       text NOT NULL,
  rule        text NOT NULL,
  target      text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now(),
  last_at     timestamptz NOT NULL DEFAULT now(),
  -- The operator said it is expected: this destination is not reported again.
  accepted_at timestamptz,
  accepted_by text,
  UNIQUE (owner, rule, target)
);

-- Destinations closed by the operator; owner NULL = all sites and applications.
CREATE TABLE IF NOT EXISTS outbound_closed (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner      text,
  address    cidr NOT NULL,
  note       text NOT NULL DEFAULT '' CHECK (length(note) <= 120),
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS outbound_closed_once ON outbound_closed(coalesce(owner, ''), address);

ALTER TABLE firewall_settings ADD COLUMN IF NOT EXISTS outbound_run timestamptz;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT ON outbound_daily TO controlapi;
    GRANT SELECT, UPDATE ON outbound_findings TO controlapi;
    GRANT SELECT, INSERT, DELETE ON outbound_closed TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (92)
  ON CONFLICT (version) DO NOTHING;
