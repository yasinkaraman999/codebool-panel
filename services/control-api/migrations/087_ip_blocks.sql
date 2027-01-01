-- Addresses the operator blocks for the whole server (docs/server-services.md).
-- cloudpanel-hostctl renders them into the nftables table inet katman_blocks.
CREATE TABLE IF NOT EXISTS ip_blocks (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  address    cidr NOT NULL UNIQUE,
  note       text NOT NULL DEFAULT '' CHECK (length(note) <= 120),
  expires_at timestamptz,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, DELETE ON ip_blocks TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (87)
  ON CONFLICT (version) DO NOTHING;
