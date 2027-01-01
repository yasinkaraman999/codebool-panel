-- Country rule and ready attacker lists of the server firewall (docs/firewall.md).
-- Shapes: firewall_rules.clean_countries() and firewall_rules.LISTS.
ALTER TABLE firewall_settings
  ADD COLUMN IF NOT EXISTS countries jsonb NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS lists     text[] NOT NULL DEFAULT '{}';
ALTER TABLE firewall_sites
  ADD COLUMN IF NOT EXISTS country_off boolean NOT NULL DEFAULT false;

INSERT INTO schema_migrations(version) VALUES (91)
  ON CONFLICT (version) DO NOTHING;
