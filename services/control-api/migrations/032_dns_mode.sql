-- Per-domain DNS provider (docs/dns-plan.md). Every domain row chooses where
-- its records live:
--   builtin     the host's own public authoritative PowerDNS (default)
--   cloudflare  the customer's Cloudflare zone, written through the root
--               helper with a token the web process never reads
--   external    any other DNS; the panel only shows and checks the records
-- `dns_credential` names a root-only credential file
-- (/etc/cloudpanel-control/cloudflare-dns/<name>.env) for cloudflare mode.
ALTER TABLE domains ADD COLUMN IF NOT EXISTS dns_mode text NOT NULL DEFAULT 'builtin';
ALTER TABLE domains ADD COLUMN IF NOT EXISTS dns_credential text;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domains_dns_mode_check') THEN
    ALTER TABLE domains ADD CONSTRAINT domains_dns_mode_check
      CHECK (dns_mode IN ('builtin', 'cloudflare', 'external'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domains_dns_credential_check') THEN
    ALTER TABLE domains ADD CONSTRAINT domains_dns_credential_check
      CHECK (dns_credential IS NULL OR dns_credential ~ '^[a-z0-9][a-z0-9_-]{0,31}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domains_dns_credential_mode_check') THEN
    -- a credential only makes sense for cloudflare mode
    ALTER TABLE domains ADD CONSTRAINT domains_dns_credential_mode_check
      CHECK (dns_credential IS NULL OR dns_mode = 'cloudflare');
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (32)
  ON CONFLICT (version) DO NOTHING;
