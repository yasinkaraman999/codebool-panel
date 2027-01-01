CREATE TABLE IF NOT EXISTS schema_migrations(version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE users (
 id text PRIMARY KEY, username text NOT NULL UNIQUE CHECK(username=lower(username)),
 password_hash text NOT NULL, role text NOT NULL CHECK(role IN ('superadmin','reseller','customer')),
 reseller_id text REFERENCES users(id), enabled boolean NOT NULL DEFAULT true,
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK((role='customer' AND reseller_id IS NOT NULL) OR (role<>'customer' AND reseller_id IS NULL))
);
CREATE TABLE reseller_quotas (
 reseller_id text PRIMARY KEY REFERENCES users(id), max_customers integer NOT NULL CHECK(max_customers BETWEEN 0 AND 10000),
 max_sites integer NOT NULL CHECK(max_sites BETWEEN 0 AND 10000), ram_mb integer NOT NULL CHECK(ram_mb BETWEEN 0 AND 1000000),
 cpu_millis integer NOT NULL CHECK(cpu_millis BETWEEN 0 AND 1000000)
);
CREATE TABLE sessions(token_hash text PRIMARY KEY, user_id text NOT NULL REFERENCES users(id), expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE login_limits(key text PRIMARY KEY, attempts integer NOT NULL, window_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE sites(id text PRIMARY KEY CHECK(id IN ('php-demo','node-demo')), domain text NOT NULL UNIQUE, runtime text NOT NULL, owner_id text REFERENCES users(id), ram_mb integer NOT NULL, cpu_millis integer NOT NULL);
INSERT INTO sites VALUES ('php-demo','php.demo.test','php-fpm',NULL,128,500),('node-demo','node.demo.test','docker',NULL,256,500);
CREATE TABLE jobs(id text PRIMARY KEY, operation text NOT NULL, quota text, status text NOT NULL CHECK(status IN ('queued','running','succeeded','failed')), result text, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), actor_id text REFERENCES users(id), site_id text REFERENCES sites(id));
CREATE INDEX jobs_site ON jobs(site_id);
INSERT INTO schema_migrations(version) VALUES(1);
