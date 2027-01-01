CREATE TABLE site_network (
 site_id text PRIMARY KEY REFERENCES sites(id),
 mode text NOT NULL CHECK(mode IN ('local_test','external')),
 desired_generation integer NOT NULL DEFAULT 1 CHECK(desired_generation BETWEEN 1 AND 1000000),
 active_generation integer,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','running','ready','failed','pending_external')),
 dns_state text NOT NULL DEFAULT 'pending' CHECK(dns_state IN ('pending','ready','failed','pending_external')),
 tls_state text NOT NULL DEFAULT 'pending' CHECK(tls_state IN ('pending','ready','failed','pending_external')),
 detail text, fingerprint text CHECK(fingerprint IS NULL OR fingerprint ~ '^[0-9a-f]{64}$'),
 expires timestamptz, verified_at timestamptz, updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE jobs ADD COLUMN request_id text;
CREATE UNIQUE INDEX jobs_actor_network_request ON jobs(COALESCE(actor_id,'system'),request_id) WHERE request_id IS NOT NULL;
INSERT INTO site_network(site_id,mode,state,dns_state,tls_state)
 SELECT id,CASE WHEN domain LIKE '%.test' THEN 'local_test' ELSE 'external' END,
 CASE WHEN domain LIKE '%.test' THEN 'pending' ELSE 'pending_external' END,
 CASE WHEN domain LIKE '%.test' THEN 'pending' ELSE 'pending_external' END,
 CASE WHEN domain LIKE '%.test' THEN 'pending' ELSE 'pending_external' END FROM sites WHERE kind IS NOT NULL;
INSERT INTO schema_migrations(version) VALUES(4);
