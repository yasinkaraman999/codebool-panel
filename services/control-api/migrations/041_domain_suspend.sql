-- Domain-level suspension (Plesk status menu). suspended_self marks a domain
-- suspended on its own, so resuming the subscription does not resume it.
ALTER TABLE domains ADD COLUMN IF NOT EXISTS suspended_self boolean NOT NULL DEFAULT false;

INSERT INTO schema_migrations(version) VALUES (41)
  ON CONFLICT (version) DO NOTHING;
