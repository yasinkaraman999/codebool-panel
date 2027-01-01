-- Visitor statistics (docs/monitoring.md): people, page views and bots.
-- NULL means the hour was stored before these were measured.
ALTER TABLE domain_stats_hourly
  ADD COLUMN IF NOT EXISTS pageviews    bigint CHECK (pageviews >= 0),
  ADD COLUMN IF NOT EXISTS bot_requests bigint CHECK (bot_requests >= 0);

-- One row per visitor, site and UTC day. The key is a hash of site, address
-- and browser; the address itself is not kept here. Deleted after 31 days.
CREATE TABLE IF NOT EXISTS domain_visitors (
  domain_id uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  day       date NOT NULL,
  visitor   bytea NOT NULL CHECK (octet_length(visitor) = 12),
  country   text NOT NULL DEFAULT '' CHECK (country ~ '^([A-Z]{2})?$'),
  views     integer NOT NULL DEFAULT 0 CHECK (views >= 0),
  last_seen timestamptz NOT NULL,
  PRIMARY KEY (domain_id, day, visitor)
);
CREATE INDEX IF NOT EXISTS domain_visitors_day ON domain_visitors(day);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT ON domain_visitors TO controlapi;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cloudpanel_logstats') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON domain_visitors TO cloudpanel_logstats;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (89)
  ON CONFLICT (version) DO NOTHING;
