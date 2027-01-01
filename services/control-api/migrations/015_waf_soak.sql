-- WAF soak / tuning (M1): aggregated rule hits, expiring exceptions, parser state.
--
-- The scanner (root, systemd timer) reads only the new bytes of
-- /var/log/nginx/modsec-audit.log and writes one summary JSON. The control API
-- upserts the ten-minute buckets below on read, so a retry or a re-parse of the
-- same bytes is idempotent (GREATEST instead of an unconditional add).
--
-- Exceptions are additive surgery, never a global disable: the renderer emits a
-- host + URI scoped phase-1 `ctl` rule. The CHECK constraints below make an
-- unexpiring or protected-rule exception impossible to store, not just
-- impractical to create.
CREATE TABLE waf_rule_hits (
 id           bigserial   PRIMARY KEY,
 bucket_start timestamptz NOT NULL,
 host         text        NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
 rule_id      text        NOT NULL
   CONSTRAINT waf_rule_hits_rule_check CHECK (rule_id ~ '^[0-9]{1,10}$'),
 path         text        NOT NULL CHECK (length(path) BETWEEN 1 AND 1024),
 hits         bigint      NOT NULL DEFAULT 0 CHECK (hits >= 0),
 blocked      bigint      NOT NULL DEFAULT 0 CHECK (blocked >= 0 AND blocked <= hits),
 severity     smallint    NOT NULL DEFAULT 0 CHECK (severity BETWEEN 0 AND 7),
 last_seen    timestamptz NOT NULL,
 CONSTRAINT waf_rule_hits_unique UNIQUE (bucket_start, host, rule_id, path)
);

CREATE INDEX waf_rule_hits_recent ON waf_rule_hits(bucket_start DESC);
CREATE INDEX waf_rule_hits_rule ON waf_rule_hits(rule_id, bucket_start DESC);
CREATE INDEX waf_rule_hits_host ON waf_rule_hits(host, bucket_start DESC);

CREATE TABLE waf_exceptions (
 id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
 host           text        NOT NULL
   CONSTRAINT waf_exceptions_host_check
   CHECK (host ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
 path_regex     text        NOT NULL
   CONSTRAINT waf_exceptions_path_check
   CHECK (length(path_regex) BETWEEN 1 AND 200 AND path_regex !~ '[\r\n"]'),
 -- NULL means "every rule on this path", which the renderer turns into a
 -- DetectionOnly downgrade for that URI only. It still requires an expiry.
 rule_id        text
   CONSTRAINT waf_exceptions_rule_check
   CHECK (rule_id IS NULL OR (rule_id ~ '^[0-9]{1,10}$'
          AND rule_id NOT IN ('949110','949100','901001','901002'))),
 reason         text        NOT NULL CHECK (length(reason) BETWEEN 8 AND 300),
 created_by     text        REFERENCES users(id),
 created_at     timestamptz NOT NULL DEFAULT now(),
 expires_at     timestamptz NOT NULL,
 active         boolean     NOT NULL DEFAULT true,
 deactivated_at timestamptz,
 CHECK (expires_at > created_at),
 CHECK ((active = false) = (deactivated_at IS NOT NULL))
);

CREATE INDEX waf_exceptions_active ON waf_exceptions(host, expires_at)
  WHERE active;
CREATE INDEX waf_exceptions_expiry ON waf_exceptions(expires_at);

-- Single-row mirror of the helper's byte offset for the dashboard. The helper
-- keeps the authoritative state file; this row makes drift visible.
CREATE TABLE waf_soak_state (
 id         integer     PRIMARY KEY DEFAULT 1 CHECK (id = 1),
 "offset"   bigint      NOT NULL DEFAULT 0 CHECK ("offset" >= 0),
 inode      bigint,
 rotated_at timestamptz,
 updated_at timestamptz NOT NULL DEFAULT now()
);

-- Append-only trail for exception create/delete and alert openings. Reason and
-- host are kept here too, so deleting a row does not delete its history.
CREATE TABLE waf_soak_audit (
 id           bigserial   PRIMARY KEY,
 at           timestamptz NOT NULL DEFAULT now(),
 actor        text        REFERENCES users(id),
 action       text        NOT NULL
   CONSTRAINT waf_soak_audit_action_check
   CHECK (action IN ('create','delete','apply','alert')),
 exception_id uuid        REFERENCES waf_exceptions(id) ON DELETE SET NULL,
 detail       jsonb       NOT NULL DEFAULT '{}'::jsonb
   CONSTRAINT waf_soak_audit_detail_size CHECK (pg_column_size(detail) <= 4096)
);
CREATE INDEX waf_soak_audit_recent ON waf_soak_audit(at DESC);

INSERT INTO schema_migrations(version) VALUES(15);
