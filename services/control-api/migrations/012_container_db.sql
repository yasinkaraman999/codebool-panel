-- Container-runtime database access (M1).
--
-- One deterministic, persisted bridge address per site. The address is written
-- once (first allocation) and never recomputed, because every exact-IP MariaDB
-- grant is keyed to it: a renumber would silently break authentication.
--
-- Name/address plan for cloudpanel-sites / 172.30.0.0/24:
--   .1        gateway = host = MariaDB listener
--   .2-.9     reserved
--   .10-.250  sites (241 slots)
--   .251-.254 reserved
CREATE TABLE site_bridge_address (
 site_id text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
 bridge text NOT NULL DEFAULT 'cloudpanel-sites',
 ip inet NOT NULL UNIQUE
   CHECK (ip << inet '172.30.0.0/24' AND ip >= inet '172.30.0.10' AND ip <= inet '172.30.0.250'),
 created_at timestamptz NOT NULL DEFAULT now()
);
-- The allocator is the only writer; UNIQUE(ip) is the hard cross-site guarantee.

-- Which MariaDB account host a registry row authenticates from: the unix socket
-- ('localhost', PHP/FPM) or the site's exact bridge address (container kinds).
-- Persisted so verify/reconcile never re-derive it.
ALTER TABLE site_databases
  ADD COLUMN account_host text NOT NULL DEFAULT 'localhost'
    CONSTRAINT site_databases_account_host_check
    CHECK (account_host = 'localhost'
           OR account_host ~ '^172\.30\.0\.(1[0-9]|[2-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|250)$');

-- Rotation is a bounded stop/replace with rollback; the registry row must be
-- able to represent it while the old container is still serving.
ALTER TABLE site_databases DROP CONSTRAINT IF EXISTS site_databases_status_check;
ALTER TABLE site_databases ADD CONSTRAINT site_databases_status_check
  CHECK (status IN ('provisioning','ready','deleting','deleted','failed','rotating'));

INSERT INTO schema_migrations(version) VALUES(12);
