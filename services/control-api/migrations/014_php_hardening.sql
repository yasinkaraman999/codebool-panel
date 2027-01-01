-- PHP hardening (M1): effective per-site limits, superadmin overrides and
-- writable storage accounting.
--
-- The effective row is the source of truth for both the pool and the systemd
-- slice; the root helper re-reads it on every apply. Defaults mirror
-- php_hardening_core.PROFILES. CHECK constraints repeat the API bounds so a
-- direct SQL edit cannot escape the hard envelope.
CREATE TABLE site_php_settings (
 site_id text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE
   CHECK (site_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
 max_children integer NOT NULL CHECK (max_children BETWEEN 1 AND 32),
 memory_limit_mb integer NOT NULL CHECK (memory_limit_mb BETWEEN 64 AND 2048),
 max_requests integer NOT NULL DEFAULT 500 CHECK (max_requests BETWEEN 50 AND 100000),
 max_execution_time integer NOT NULL DEFAULT 60 CHECK (max_execution_time BETWEEN 5 AND 600),
 request_terminate_timeout integer NOT NULL DEFAULT 65 CHECK (request_terminate_timeout BETWEEN 5 AND 900),
 upload_max_filesize_mb integer NOT NULL CHECK (upload_max_filesize_mb BETWEEN 1 AND 512),
 post_max_size_mb integer NOT NULL CHECK (post_max_size_mb BETWEEN 1 AND 1024),
 tasks_max integer NOT NULL CHECK (tasks_max BETWEEN 4 AND 512),
 cpu_millis integer NOT NULL CHECK (cpu_millis BETWEEN 50 AND 1000),
 memory_max_mb integer NOT NULL CHECK (memory_max_mb BETWEEN 128 AND 4096),
 composer_enabled boolean NOT NULL DEFAULT true,
 composer_scripts boolean NOT NULL DEFAULT false,
 overridden_by text REFERENCES users(id),
 updated_at timestamptz NOT NULL DEFAULT now(),
 CHECK (request_terminate_timeout >= max_execution_time),
 CHECK (post_max_size_mb >= upload_max_filesize_mb),
 CHECK (memory_max_mb >= memory_limit_mb)
);

CREATE TABLE site_storage (
 site_id text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE
   CHECK (site_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
 path text NOT NULL CHECK (path ~ '^/home/ks[0-9a-f]{18}/storage$'),
 bytes bigint NOT NULL DEFAULT 0 CHECK (bytes >= 0),
 files bigint NOT NULL DEFAULT 0 CHECK (files >= 0),
 quota_mb integer NOT NULL DEFAULT 512 CHECK (quota_mb BETWEEN 64 AND 40960),
 measured_at timestamptz,
 updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX site_storage_measured ON site_storage(measured_at);

-- Seed every existing managed PHP site so the helper never falls back to a
-- stale default after this migration. Demonstration rows (`php-demo`) are not
-- UUIDs and are intentionally skipped.
INSERT INTO site_php_settings (
 site_id, max_children, memory_limit_mb, upload_max_filesize_mb,
 post_max_size_mb, tasks_max, cpu_millis, memory_max_mb)
SELECT id,
 CASE profile WHEN 'small' THEN 8 ELSE 4 END,
 CASE profile WHEN 'small' THEN 512 ELSE 256 END,
 CASE profile WHEN 'small' THEN 16 ELSE 8 END,
 CASE profile WHEN 'small' THEN 20 ELSE 10 END,
 CASE profile WHEN 'small' THEN 64 ELSE 32 END,
 CASE profile WHEN 'small' THEN 500 ELSE 250 END,
 CASE profile WHEN 'small' THEN 1024 ELSE 512 END
FROM sites
WHERE kind='php'
  AND id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

INSERT INTO site_storage (site_id, path, quota_mb)
SELECT id, '/home/ks' || substr(replace(id, '-', ''), 1, 18) || '/storage',
       CASE profile WHEN 'small' THEN 2048 ELSE 512 END
FROM sites
WHERE kind='php'
  AND id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
ON CONFLICT (site_id) DO NOTHING;

INSERT INTO schema_migrations(version) VALUES (14);
