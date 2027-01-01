-- Opt-in public DNS for sites: one managed CNAME per site to the shared
-- Cloudflare Tunnel. The row is the control-plane intent; the root-owned
-- cloudpanel-site-dns helper is the only writer of Cloudflare records.
--
-- * hostname is the public name (a single label under an allowed zone). The
--   unique constraint makes two sites unable to claim the same name and gives
--   the API a 409 when a race is lost.
-- * record_id/target let the helper/reconcile verify the exact record it
--   created; a record without the matching Cloudflare comment is never
--   modified or deleted.
-- * status: pending (write in flight), enabled, failed. There is no "disabled"
--   row: disabling deletes the row after removing the record, so a site with
--   no row has opt-in off. Existing sites keep opt-out because no row exists.
--
-- ON DELETE CASCADE keeps the inventory consistent when a site is deleted.
-- Reconcile separately removes orphaned records that still carry the
-- cloudpanel-site:<site_id> comment after a cascade.
CREATE TABLE site_dns (
  site_id    text PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  hostname   text NOT NULL UNIQUE
             CHECK (hostname = lower(hostname)
                    AND hostname ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
                    AND length(hostname) BETWEEN 8 AND 253),
  record_id  text CHECK (record_id IS NULL OR record_id ~ '^[A-Za-z0-9_-]{8,64}$'),
  target     text CHECK (target IS NULL OR target ~ '^[a-z0-9.-]{4,253}$'),
  status     text NOT NULL DEFAULT 'pending'
             CHECK (status IN ('pending', 'enabled', 'failed')),
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 500),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX site_dns_status ON site_dns(status);
CREATE INDEX site_dns_hostname ON site_dns(hostname);

INSERT INTO schema_migrations(version) VALUES(20);
