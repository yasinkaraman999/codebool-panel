-- WAF (M1): per-site opt-out plus aggregated ModSecurity events.
--
-- sites.waf_disabled is the control-plane intent. The root helper writes the
-- matching site-mode file; the patcher keeps the include present for every
-- site. Default false preserves the M1 DetectionOnly policy for existing and
-- new sites.
--
-- waf_events is an aggregation cache. The helper parses only the new bytes of
-- /var/log/nginx/modsec-audit.log (offset file) and the API upserts the events
-- on read; the unique key makes retries idempotent.
ALTER TABLE sites
  ADD COLUMN waf_disabled boolean NOT NULL DEFAULT false;

CREATE TABLE waf_events (
 id         bigserial   PRIMARY KEY,
 mode       text        NOT NULL
   CONSTRAINT waf_events_mode_check
   CHECK (mode IN ('off','detection','active')),
 rule_id    text        NOT NULL
   CONSTRAINT waf_events_rule_id_check CHECK (rule_id ~ '^[0-9]{1,10}$'),
 uri        text        NOT NULL,
 host       text        NOT NULL,
 count      bigint      NOT NULL DEFAULT 0
   CONSTRAINT waf_events_count_check CHECK (count >= 0),
 last_seen  timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT waf_events_unique UNIQUE (mode, rule_id, uri, host)
);

CREATE INDEX waf_events_last_seen ON waf_events(last_seen DESC);
CREATE INDEX waf_events_rule ON waf_events(rule_id);
CREATE INDEX waf_events_host ON waf_events(host);

INSERT INTO schema_migrations(version) VALUES(13);
