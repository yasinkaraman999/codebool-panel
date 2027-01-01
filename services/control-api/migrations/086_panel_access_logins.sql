-- Who may open the panel from where, and login notifications
-- (docs/panel-access.md). addresses: [{"address": "1.2.3.0/24", "note": "ofis"}]
CREATE TABLE IF NOT EXISTS panel_access (
  id         boolean PRIMARY KEY DEFAULT true CHECK (id),
  scope      text NOT NULL DEFAULT 'off' CHECK (scope IN ('off', 'admin', 'all')),
  addresses  jsonb NOT NULL DEFAULT '[]'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO panel_access(id) VALUES (true) ON CONFLICT DO NOTHING;

INSERT INTO notification_types(key, audience, enabled) VALUES
  ('op_login',     'operator', true),
  ('op_ssh_login', 'operator', true)
  ON CONFLICT (key) DO NOTHING;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, UPDATE ON panel_access TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (86)
  ON CONFLICT (version) DO NOTHING;
