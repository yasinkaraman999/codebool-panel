-- Backup manager (Plesk-style): full/incremental chains, per-run options and
-- comment, storage location and run warnings. Generation-1 rows keep the
-- defaults: a full run stored locally, a chain of length one.
ALTER TABLE backup_runs
  ADD COLUMN IF NOT EXISTS backup_type text NOT NULL DEFAULT 'full'
    CHECK (backup_type IN ('full','incremental')),
  ADD COLUMN IF NOT EXISTS chain_id text
    CHECK (chain_id IS NULL OR chain_id ~ '^[0-9]{8}T[0-9]{6}Z$'),
  ADD COLUMN IF NOT EXISTS parent_snapshot text
    CHECK (parent_snapshot IS NULL OR parent_snapshot ~ '^[0-9]{8}T[0-9]{6}Z$'),
  ADD COLUMN IF NOT EXISTS comment text
    CHECK (comment IS NULL OR length(comment) <= 200),
  ADD COLUMN IF NOT EXISTS storage text NOT NULL DEFAULT 'local'
    CHECK (storage IN ('local','remote','both')),
  ADD COLUMN IF NOT EXISTS options jsonb
    CHECK (options IS NULL OR jsonb_typeof(options) = 'object'),
  ADD COLUMN IF NOT EXISTS warnings jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(warnings) = 'array'),
  ADD COLUMN IF NOT EXISTS content jsonb
    CHECK (content IS NULL OR jsonb_typeof(content) = 'object');

CREATE INDEX IF NOT EXISTS backup_runs_chain ON backup_runs(chain_id)
  WHERE chain_id IS NOT NULL;

INSERT INTO schema_migrations(version) VALUES (53)
  ON CONFLICT (version) DO NOTHING;
