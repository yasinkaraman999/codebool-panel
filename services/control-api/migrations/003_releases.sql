CREATE TABLE releases (
 id text PRIMARY KEY, site_id text NOT NULL REFERENCES sites(id), actor_id text NOT NULL REFERENCES users(id),
 request_id text NOT NULL, source text NOT NULL CHECK(source IN ('zip','github','rollback')),
 retained boolean NOT NULL DEFAULT false,
 source_digest text, config text NOT NULL, target_id text REFERENCES releases(id),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','running','ready','failed')),
 logs text NOT NULL DEFAULT '' CHECK(length(logs)<=65536),
 stage text NOT NULL DEFAULT 'queued', created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(actor_id,request_id)
);
CREATE INDEX releases_site ON releases(site_id,created_at);
ALTER TABLE sites ADD COLUMN active_release text REFERENCES releases(id);
ALTER TABLE jobs ADD COLUMN release_id text REFERENCES releases(id);
CREATE UNIQUE INDEX one_active_site_job ON jobs(site_id) WHERE status IN ('queued','running','pending','provisioning') AND site_id IS NOT NULL;
INSERT INTO schema_migrations(version) VALUES(3);
