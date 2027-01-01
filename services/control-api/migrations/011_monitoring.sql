-- Durable alert state only. Metric samples stay in the exporter's memory rings;
-- writing one row per sample would add WAL churn to a 39%-full 30 G disk.
--
-- Additive: no existing table is altered except for one read-only helper index
-- on jobs. Apply once; the trailing schema_migrations insert fails on a
-- duplicate version, which is the 005-010 convention.
CREATE TABLE alerts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  fingerprint   text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{16}$'),
  rule          text NOT NULL CHECK (rule ~ '^[a-z][a-z0-9_]{2,40}$'),
  severity      text NOT NULL CHECK (severity IN ('warning','critical')),
  status        text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open','acknowledged','resolved')),
  scope         text NOT NULL DEFAULT 'host'
                CHECK (scope IN ('host','global','site','source')),
  site_id       text REFERENCES sites(id) ON DELETE CASCADE,
  summary       text NOT NULL CHECK (length(summary) BETWEEN 1 AND 300),
  detail        jsonb NOT NULL DEFAULT '{}'::jsonb
                CHECK (pg_column_size(detail) <= 4096),
  value         double precision,
  threshold     double precision,
  first_seen    timestamptz NOT NULL DEFAULT now(),
  last_seen     timestamptz NOT NULL DEFAULT now(),
  opened_at     timestamptz NOT NULL DEFAULT now(),
  resolved_at   timestamptz,
  acked_at      timestamptz,
  acked_by      text REFERENCES users(id),
  notified_at   timestamptz,
  repeat_count  integer NOT NULL DEFAULT 0 CHECK (repeat_count >= 0),
  -- A resolved row always carries its resolution time and an open row never
  -- does; this is what lets the partial unique index below be trustworthy.
  CHECK ((status = 'resolved') = (resolved_at IS NOT NULL))
);
-- One open row per fingerprint: the dedup guarantee, enforced by the database
-- rather than by the exporter's in-memory state.
CREATE UNIQUE INDEX alerts_one_open
  ON alerts(fingerprint) WHERE status <> 'resolved';
CREATE INDEX alerts_open_severity ON alerts(severity, opened_at DESC)
  WHERE status <> 'resolved';
CREATE INDEX alerts_site_opened ON alerts(site_id, opened_at DESC);

-- Append-only acknowledgement audit. The current ack state stays on alerts.
CREATE TABLE alert_ack (
  id         bigserial PRIMARY KEY,
  alert_id   uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  user_id    text REFERENCES users(id),
  note       text CHECK (note IS NULL OR length(note) <= 500),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_ack_alert ON alert_ack(alert_id, created_at DESC);

-- Serves the 60 s queue/oldest-open queries without scanning job history.
CREATE INDEX jobs_status_created ON jobs(status, created_at);
INSERT INTO schema_migrations(version) VALUES(11);
