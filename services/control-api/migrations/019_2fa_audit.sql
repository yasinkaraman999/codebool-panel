-- Two-factor authentication (RFC 6238 TOTP) and the authentication audit trail.
--
-- No plaintext secret is stored: user_totp.secret holds an HMAC-CTR sealed
-- value ("v1.<nonce>.<ciphertext>.<tag>") keyed from
-- /etc/cloudpanel-control/totp.key (mode 0600). Recovery codes are one-way
-- hashes. auth_events keeps the IP/UA needed for the admin audit viewer and a
-- small JSON meta; it never stores a code, secret or password.
--
-- auth_policy defaults to "optional" for every role so the migration cannot
-- lock an existing administrator out. The rollout flips superadmin to
-- "required" only after a working enrollment is proven (docs/auth-2fa.md).
CREATE TABLE auth_policy (
  role       text PRIMARY KEY CHECK (role IN ('superadmin','reseller','customer')),
  mode       text NOT NULL DEFAULT 'optional' CHECK (mode IN ('off','optional','required')),
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO auth_policy(role, mode) VALUES
  ('superadmin','optional'), ('reseller','optional'), ('customer','optional');

CREATE TABLE user_totp (
  user_id       text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret        text NOT NULL
                CHECK (secret ~ '^v1\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+$'
                       AND length(secret) <= 220),
  confirmed_at  timestamptz,
  last_used_at  timestamptz,
  -- Highest accepted 30 s step; a code for a lower/equal step is a replay.
  last_step     bigint,
  failure_count integer NOT NULL DEFAULT 0 CHECK (failure_count BETWEEN 0 AND 1000),
  locked_until  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_totp_locked ON user_totp(locked_until) WHERE locked_until IS NOT NULL;

CREATE TABLE user_recovery_codes (
  id         bigserial PRIMARY KEY,
  user_id    text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  text NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hash)
);
CREATE INDEX user_recovery_unused ON user_recovery_codes(user_id) WHERE used_at IS NULL;
CREATE INDEX user_recovery_user ON user_recovery_codes(user_id, created_at DESC);

CREATE TABLE auth_events (
  id         bigserial PRIMARY KEY,
  user_id    text REFERENCES users(id) ON DELETE SET NULL,
  username   text NOT NULL CHECK (length(username) BETWEEN 1 AND 64),
  type       text NOT NULL CHECK (type ~ '^[a-z0-9_]{3,48}$'),
  ip         text CHECK (ip IS NULL OR length(ip) <= 45),
  ua         text CHECK (ua IS NULL OR length(ua) <= 300),
  created_at timestamptz NOT NULL DEFAULT now(),
  meta       jsonb NOT NULL DEFAULT '{}'::jsonb
             CHECK (pg_column_size(meta) <= 2048)
);
CREATE INDEX auth_events_created ON auth_events(created_at DESC);
CREATE INDEX auth_events_actor ON auth_events(username, created_at DESC);
CREATE INDEX auth_events_type ON auth_events(type, created_at DESC);
CREATE INDEX auth_events_user ON auth_events(user_id, created_at DESC);

-- Login/verify throttling that survives a restart (login_limits is the
-- pre-existing login counter; this one also covers step-up and recovery).
CREATE TABLE auth_limits (
  key        text PRIMARY KEY,
  attempts   integer NOT NULL,
  window_at  timestamptz NOT NULL DEFAULT now()
);

-- A session created before the second step is not usable for API calls:
-- authenticate() rejects anything but mfa_state='verified'. Pending and
-- enrollment sessions are short-lived (10 minutes) and are rotated on step-up.
ALTER TABLE sessions
  ADD COLUMN mfa_state text NOT NULL DEFAULT 'verified'
  CHECK (mfa_state IN ('verified','pending','enroll'));
CREATE INDEX sessions_mfa ON sessions(mfa_state) WHERE mfa_state <> 'verified';

INSERT INTO schema_migrations(version) VALUES(19);
