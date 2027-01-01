-- Per-domain traffic statistics derived from nginx access logs.
--
-- One row per domain per UTC hour. The parser job (ops/cloudpanel-logstats-job)
-- streams new bytes from a persisted offset and UPSERTs into these tables, so
-- re-running the job never double-counts a window that was already committed.
--
-- Retention: 90 days, enforced by the parser job on every run (DELETE below is
-- the documented contract, not a second scheduler). Top lists are capped at 20
-- entries per dimension and latency is an ms histogram, never raw requests.
CREATE TABLE IF NOT EXISTS domain_stats_hourly (
  domain_id  uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  hour       timestamptz NOT NULL,
  requests   bigint NOT NULL DEFAULT 0 CHECK (requests >= 0),
  bytes      bigint NOT NULL DEFAULT 0 CHECK (bytes >= 0),
  -- {"2xx":123,"3xx":4,"4xx":5,"5xx":1}
  statuses   jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (jsonb_typeof(statuses) = 'object'
                    AND pg_column_size(statuses) <= 8192),
  -- {"urls":[["/",10]],"ips":[["1.2.3.4",4]],"uas":[["curl/8",2]],
  --  "statuses":[["200",9]]}
  top        jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (jsonb_typeof(top) = 'object'
                    AND pg_column_size(top) <= 32768),
  -- {"count":n,"sum":ms,"max":ms,"hist":[..11 buckets..]}
  latency    jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (jsonb_typeof(latency) = 'object'
                    AND pg_column_size(latency) <= 4096),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (domain_id, hour)
);
CREATE INDEX IF NOT EXISTS domain_stats_hourly_hour
  ON domain_stats_hourly(hour DESC);
CREATE INDEX IF NOT EXISTS domain_stats_hourly_updated
  ON domain_stats_hourly(updated_at DESC);

-- Byte offset and inode of the source file. ``source`` is reserved for future
-- access-log variants; only 'access' is written today.
CREATE TABLE IF NOT EXISTS domain_stats_state (
  domain_id  uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  source     text NOT NULL DEFAULT 'access'
             CHECK (source ~ '^[a-z][a-z0-9_-]{0,31}$'),
  -- ``offset`` is a PostgreSQL keyword, hence the explicit prefix.
  byte_offset bigint NOT NULL DEFAULT 0 CHECK (byte_offset >= 0),
  inode      bigint NOT NULL DEFAULT 0 CHECK (inode >= 0),
  file_size  bigint NOT NULL DEFAULT 0 CHECK (file_size >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (domain_id, source)
);
CREATE INDEX IF NOT EXISTS domain_stats_state_updated
  ON domain_stats_state(updated_at DESC);

INSERT INTO schema_migrations(version) VALUES (23)
ON CONFLICT (version) DO NOTHING;
