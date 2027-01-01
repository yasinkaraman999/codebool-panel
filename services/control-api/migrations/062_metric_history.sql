-- Persistent 30-day graph history (2026-12-16). The exporter keeps at most
-- seven days in memory and loses it on restart; cloudpanel-metrics-history
-- (timer, every 5 minutes) copies the current values here: host series
-- (key 'host:<name>') and per-site RAM/CPU ('mem:site:<hex18>',
-- 'cpu:site:<hex18>'). ts is the 5-minute bucket, so a rerun inside the same
-- bucket overwrites instead of adding a row. Rows older than 31 days are
-- deleted by the sampler on every run (BRIN on ts keeps that cheap).
CREATE TABLE IF NOT EXISTS metric_history (
  key text NOT NULL CHECK (length(key) <= 96),
  ts timestamptz NOT NULL,
  value real NOT NULL,
  PRIMARY KEY (key, ts)
);
CREATE INDEX IF NOT EXISTS metric_history_ts_brin ON metric_history USING brin (ts);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON metric_history TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (62)
  ON CONFLICT (version) DO NOTHING;
