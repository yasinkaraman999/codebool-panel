-- Traffic overuse policy per subscription: 'allow' (warn only, default) or
-- 'suspend' (the API checker suspends it). suspend_reason explains why a
-- subscription is suspended (shown in the panel, cleared on resume).
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS traffic_policy text NOT NULL DEFAULT 'allow'
  CHECK (traffic_policy IN ('allow','suspend'));
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS suspend_reason text
  CHECK (suspend_reason IS NULL OR length(suspend_reason) <= 200);

INSERT INTO schema_migrations(version) VALUES (46)
  ON CONFLICT (version) DO NOTHING;
