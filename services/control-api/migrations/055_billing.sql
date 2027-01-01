-- Billing and automatic suspension (docs/billing.md).
--
-- * Several currencies may be enabled; there is no FX conversion: a plan has
--   its own price per currency and period (monthly / yearly).
-- * Tax (KDV/VAT) is added on top of the price and stored on the invoice as a
--   snapshot (name + rate), so editing a rate never changes an issued invoice.
-- * Billing is opt-in per subscription (billing_enabled defaults to false), so
--   no existing subscription is ever invoiced or suspended by this migration.
-- * suspend_source records why a subscription is suspended; the billing loop
--   only ever resumes rows it suspended itself ('billing').
-- * Payments are recorded manually for now; method/provider/provider_ref keep
--   room for a gateway (iyzico, PayTR) without a schema change.
SET CONSTRAINTS ALL IMMEDIATE;

ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS suspend_source text
  CHECK (suspend_source IS NULL OR suspend_source IN ('manual','traffic','billing'));
-- Existing suspensions: the traffic checker always wrote this exact reason.
UPDATE subscriptions
   SET suspend_source = CASE WHEN suspend_reason = 'Aylık trafik kotası aşıldı'
                             THEN 'traffic' ELSE 'manual' END
 WHERE status = 'suspended' AND suspend_source IS NULL;

CREATE TABLE IF NOT EXISTS billing_currencies (
  code       text PRIMARY KEY CHECK (code ~ '^[A-Z]{3}$'),
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 40),
  symbol     text NOT NULL DEFAULT '' CHECK (length(symbol) <= 4),
  enabled    boolean NOT NULL DEFAULT false,
  sort       integer NOT NULL DEFAULT 100,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO billing_currencies(code, name, symbol, enabled, sort) VALUES
  ('TRY', 'Türk lirası', '₺', true, 1),
  ('USD', 'ABD doları', '$', false, 2),
  ('EUR', 'Euro', '€', false, 3)
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS billing_tax_rates (
  id         serial PRIMARY KEY,
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
  rate       numeric(5,2) NOT NULL CHECK (rate >= 0 AND rate <= 100),
  is_default boolean NOT NULL DEFAULT false,
  active     boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (NOT is_default OR active)
);
CREATE UNIQUE INDEX IF NOT EXISTS billing_tax_rates_one_default
  ON billing_tax_rates(is_default) WHERE is_default;
INSERT INTO billing_tax_rates(name, rate, is_default)
SELECT 'KDV %20', 20.00, true
 WHERE NOT EXISTS (SELECT 1 FROM billing_tax_rates);
INSERT INTO billing_tax_rates(name, rate, is_default)
SELECT 'KDV %0 (yurt dışı)', 0.00, false
 WHERE NOT EXISTS (SELECT 1 FROM billing_tax_rates WHERE rate = 0);

CREATE TABLE IF NOT EXISTS billing_plan_prices (
  plan_key   text NOT NULL REFERENCES service_plans(key) ON UPDATE CASCADE ON DELETE CASCADE,
  currency   text NOT NULL REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  period     text NOT NULL CHECK (period IN ('monthly','yearly')),
  amount     numeric(14,2) NOT NULL CHECK (amount >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plan_key, currency, period)
);

CREATE TABLE IF NOT EXISTS billing_settings (
  id                  smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  company_name        text NOT NULL DEFAULT '' CHECK (length(company_name) <= 160),
  company_address     text NOT NULL DEFAULT '' CHECK (length(company_address) <= 500),
  tax_office          text NOT NULL DEFAULT '' CHECK (length(tax_office) <= 80),
  tax_number          text NOT NULL DEFAULT '' CHECK (length(tax_number) <= 40),
  payment_info        text NOT NULL DEFAULT '' CHECK (length(payment_info) <= 1000),
  invoice_note        text NOT NULL DEFAULT '' CHECK (length(invoice_note) <= 500),
  invoice_prefix      text NOT NULL DEFAULT 'CB' CHECK (invoice_prefix ~ '^[A-Z0-9]{1,8}$'),
  issue_days_before   integer NOT NULL DEFAULT 7 CHECK (issue_days_before BETWEEN 0 AND 60),
  warn_days           integer NOT NULL DEFAULT 3 CHECK (warn_days BETWEEN 0 AND 60),
  suspend_days        integer NOT NULL DEFAULT 7 CHECK (suspend_days BETWEEN 1 AND 120),
  default_currency    text NOT NULL DEFAULT 'TRY' REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  default_tax_rate_id integer REFERENCES billing_tax_rates(id) ON DELETE SET NULL,
  updated_at          timestamptz NOT NULL DEFAULT now(),
  CHECK (warn_days <= suspend_days)
);
INSERT INTO billing_settings(id, default_tax_rate_id)
SELECT 1, (SELECT id FROM billing_tax_rates WHERE is_default LIMIT 1)
ON CONFLICT (id) DO NOTHING;

-- Per-subscription billing. paid_until is derived: greatest(billing_start,
-- the end of the latest fully paid renewal period). anchor_day keeps a
-- monthly cycle on its day (Jan 31 -> Feb 28 -> Mar 31).
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_currency text
  REFERENCES billing_currencies(code) ON UPDATE CASCADE;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_period text
  CHECK (billing_period IS NULL OR billing_period IN ('monthly','yearly'));
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_price numeric(14,2)
  CHECK (billing_price IS NULL OR billing_price >= 0);
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_tax_rate_id integer
  REFERENCES billing_tax_rates(id) ON DELETE SET NULL;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_start date;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS billing_anchor_day smallint
  CHECK (billing_anchor_day IS NULL OR billing_anchor_day BETWEEN 1 AND 31);
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS paid_until date;

-- Gapless-enough yearly counter: one row per year, bumped under a row lock in
-- the same transaction that inserts the invoice.
CREATE TABLE IF NOT EXISTS billing_invoice_counters (
  year integer PRIMARY KEY CHECK (year BETWEEN 2000 AND 9999),
  last integer NOT NULL DEFAULT 0 CHECK (last >= 0)
);

CREATE TABLE IF NOT EXISTS invoices (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  number          text UNIQUE CHECK (number IS NULL OR number ~ '^[A-Z0-9]{1,8}-[0-9]{4}-[0-9]{6,}$'),
  kind            text NOT NULL DEFAULT 'manual' CHECK (kind IN ('renewal','manual')),
  subscription_id uuid REFERENCES subscriptions(id) ON DELETE SET NULL,
  customer_id     text REFERENCES users(id) ON DELETE SET NULL,
  reseller_id     text REFERENCES users(id) ON DELETE SET NULL,
  currency        text NOT NULL REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  subtotal        numeric(14,2) NOT NULL CHECK (subtotal >= 0),
  tax_name        text NOT NULL DEFAULT '' CHECK (length(tax_name) <= 60),
  tax_rate        numeric(5,2) NOT NULL DEFAULT 0 CHECK (tax_rate >= 0 AND tax_rate <= 100),
  tax_amount      numeric(14,2) NOT NULL DEFAULT 0 CHECK (tax_amount >= 0),
  total           numeric(14,2) NOT NULL CHECK (total >= 0),
  status          text NOT NULL DEFAULT 'unpaid'
                  CHECK (status IN ('draft','unpaid','paid','cancelled')),
  period          text CHECK (period IS NULL OR period IN ('monthly','yearly')),
  period_start    date,
  period_end      date,
  issued_at       timestamptz,
  due_at          date,
  paid_at         timestamptz,
  warned_at       timestamptz,
  cancelled_at    timestamptz,
  notes           text NOT NULL DEFAULT '' CHECK (length(notes) <= 1000),
  -- Seller and buyer as they were when the invoice was issued.
  seller          jsonb NOT NULL DEFAULT '{}'::jsonb
                  CHECK (jsonb_typeof(seller) = 'object' AND pg_column_size(seller) <= 4096),
  buyer           jsonb NOT NULL DEFAULT '{}'::jsonb
                  CHECK (jsonb_typeof(buyer) = 'object' AND pg_column_size(buyer) <= 4096),
  created_by      text REFERENCES users(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (status = 'draft' OR (number IS NOT NULL AND issued_at IS NOT NULL AND due_at IS NOT NULL)),
  CHECK ((status = 'paid') = (paid_at IS NOT NULL)),
  CHECK ((status = 'cancelled') = (cancelled_at IS NOT NULL)),
  CHECK (kind <> 'renewal' OR (subscription_id IS NOT NULL AND period IS NOT NULL
                               AND period_start IS NOT NULL AND period_end IS NOT NULL)),
  CHECK (period_end IS NULL OR period_start IS NULL OR period_end > period_start)
);
-- One renewal invoice per subscription period, even when cancelled: a
-- cancelled period is never re-issued by the loop.
CREATE UNIQUE INDEX IF NOT EXISTS invoices_one_renewal
  ON invoices(subscription_id, period_start) WHERE kind = 'renewal';
CREATE INDEX IF NOT EXISTS invoices_subscription ON invoices(subscription_id, created_at DESC);
CREATE INDEX IF NOT EXISTS invoices_customer ON invoices(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS invoices_reseller ON invoices(reseller_id) WHERE reseller_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS invoices_open ON invoices(due_at) WHERE status = 'unpaid';

CREATE TABLE IF NOT EXISTS invoice_lines (
  id          bigserial PRIMARY KEY,
  invoice_id  uuid NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
  position    integer NOT NULL DEFAULT 0,
  description text NOT NULL CHECK (length(description) BETWEEN 1 AND 300),
  quantity    numeric(12,2) NOT NULL DEFAULT 1 CHECK (quantity > 0),
  unit_price  numeric(14,2) NOT NULL CHECK (unit_price >= 0),
  amount      numeric(14,2) NOT NULL CHECK (amount >= 0)
);
CREATE INDEX IF NOT EXISTS invoice_lines_invoice ON invoice_lines(invoice_id, position);

CREATE TABLE IF NOT EXISTS payments (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  invoice_id   uuid NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
  amount       numeric(14,2) NOT NULL CHECK (amount > 0),
  currency     text NOT NULL REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  -- bank_transfer | cash | card | other today; a gateway adds its own value.
  method       text NOT NULL CHECK (method ~ '^[a-z][a-z0-9_]{1,30}$'),
  provider     text CHECK (provider IS NULL OR provider ~ '^[a-z][a-z0-9_]{1,30}$'),
  provider_ref text CHECK (provider_ref IS NULL OR length(provider_ref) <= 120),
  reference    text NOT NULL DEFAULT '' CHECK (length(reference) <= 120),
  note         text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
  paid_at      timestamptz NOT NULL DEFAULT now(),
  recorded_by  text REFERENCES users(id) ON DELETE SET NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payments_invoice ON payments(invoice_id, paid_at);
CREATE UNIQUE INDEX IF NOT EXISTS payments_provider_ref
  ON payments(provider, provider_ref) WHERE provider_ref IS NOT NULL;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON billing_currencies, billing_tax_rates,
      billing_plan_prices, billing_settings, billing_invoice_counters, invoices,
      invoice_lines, payments TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE billing_tax_rates_id_seq, invoice_lines_id_seq TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (55)
  ON CONFLICT (version) DO NOTHING;
