-- Sleep/on-demand state for container sites (Wave 1A: schema only).
--
-- Additive: sites.kind and sites.state are not touched, so every existing
-- scope (kind check 006) and readiness predicate (state='ready') is unchanged.
-- Apply once: the trailing schema_migrations insert fails on a duplicate
-- version, which is the 005-008 convention.
ALTER TABLE sites
  ADD COLUMN sleep_enabled   boolean     NOT NULL DEFAULT false,
  ADD COLUMN sleep_state     text        NOT NULL DEFAULT 'awake'
    CONSTRAINT sites_sleep_state_check
    CHECK (sleep_state IN ('awake','sleeping','waking','error')),
  ADD COLUMN last_request_at timestamptz,
  ADD COLUMN last_wake_at    timestamptz,
  ADD COLUMN last_sleep_at   timestamptz,
  ADD COLUMN wake_failures   integer     NOT NULL DEFAULT 0,
  -- Desired sleep intent. `false` records a disable that arrived while the site
  -- was asleep; the scheduler never sleeps or wakes a site whose intent is off
  -- and the next explicit wake/enable clears it. The CHECK keeps the intent
  -- representable: a pending disable is only meaningful while sleep is enabled.
  ADD COLUMN sleep_desired   boolean     NOT NULL DEFAULT true,
  ADD CONSTRAINT sites_sleep_desired_check CHECK (sleep_desired OR sleep_enabled);

-- One row per sleep decision, written by the root helper (as postgres).
-- site_id is text because sites.id is text in 001; a uuid column would be
-- rejected by the foreign key.
CREATE TABLE sleep_events (
 id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
 site_id    text        NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
 event      text        NOT NULL CHECK (event IN
              ('wake_request','wake_ok','wake_fail','sleep','wake_skip','activity_flush')),
 detail     text,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sleep_events_site_created ON sleep_events(site_id, created_at DESC);
INSERT INTO schema_migrations(version) VALUES(9);
