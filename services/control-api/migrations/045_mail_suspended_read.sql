-- Postfix/Dovecot (role cloudpanel-mail) read only hostname+status of panel
-- domains, so a suspended domain defers inbound mail (450) and blocks login.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cloudpanel-mail') THEN
    EXECUTE 'GRANT SELECT (hostname, status) ON domains TO "cloudpanel-mail"';
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (45)
  ON CONFLICT (version) DO NOTHING;
