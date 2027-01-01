-- Alert threshold overrides edited in the panel (Monitoring → Eşikler).
-- Only keys that differ from the exporter's built-in THRESHOLDS are stored;
-- "Varsayılana dön" deletes the rows. The exporter reads this table in its
-- one-minute snapshot SQL and validates every value again (bounds and
-- warning/critical ordering) before merging it, so a bad row can only fall
-- back to the default, never disable a rule. Backup ages are stored in
-- seconds (the UI shows hours).
CREATE TABLE IF NOT EXISTS metric_thresholds (
  key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{2,40}$'),
  value double precision NOT NULL CHECK (value = value AND value > -1e12 AND value < 1e12),
  updated_by text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON metric_thresholds TO controlapi;
  END IF;
  -- The exporter only reads (deploy repeats this after it creates the role).
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cloudpanel-metrics') THEN
    GRANT SELECT ON metric_thresholds TO "cloudpanel-metrics";
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (61)
  ON CONFLICT (version) DO NOTHING;
