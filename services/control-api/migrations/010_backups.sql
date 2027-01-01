-- Backup runs are the unit of retention and the UI's timeline. A run row exists
-- before any file does (queued), so a crashed helper is visible and cannot hide.
CREATE TABLE backup_runs (
  id             uuid PRIMARY KEY,
  status         text NOT NULL CHECK (status IN
                   ('queued','running','succeeded','failed','verified','pruned')),
  trigger        text NOT NULL CHECK (trigger IN ('schedule','manual')),
  target         text NOT NULL DEFAULT 'local',
  snapshot       text,                       -- run directory name, e.g. 20261119T034002Z
  started_at     timestamptz NOT NULL DEFAULT now(),
  finished_at    timestamptz,
  duration_ms    integer,
  bytes          bigint  NOT NULL DEFAULT 0,
  raw_bytes      bigint  NOT NULL DEFAULT 0,
  artifact_count integer NOT NULL DEFAULT 0,
  retention_class text CHECK (retention_class IN ('daily','weekly','monthly','manual')),
  pinned         boolean NOT NULL DEFAULT false,
  pruned_at      timestamptz,
  verified_at    timestamptz,
  verify_detail  text,
  error_code     text,                       -- closed set: insufficient_space, target_unwritable,
                                             -- dump_failed, verify_failed, interrupted, config_invalid
  error_detail   text,                       -- scrubbed, bounded
  actor_id       text REFERENCES users(id)   -- manual runs only
);
CREATE INDEX backup_runs_started ON backup_runs(started_at DESC);
CREATE UNIQUE INDEX backup_runs_one_active ON backup_runs((true))
  WHERE status IN ('queued','running');
CREATE UNIQUE INDEX backup_runs_snapshot ON backup_runs(snapshot) WHERE snapshot IS NOT NULL;

CREATE TABLE backup_artifacts (
  run_id     uuid NOT NULL REFERENCES backup_runs(id) ON DELETE CASCADE,
  name       text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9.-]{0,80}$'),
  kind       text NOT NULL CHECK (kind IN ('pg_dump','mariadb','sqlite','tar','json')),
  source     text NOT NULL,
  bytes      bigint NOT NULL,
  raw_bytes  bigint,
  sha256     char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  compression text,
  encryption text,
  verified   boolean NOT NULL DEFAULT false,
  PRIMARY KEY (run_id, name)
);
INSERT INTO schema_migrations(version) VALUES(10);
