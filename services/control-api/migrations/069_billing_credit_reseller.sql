-- Payment notices, part 2 (docs/billing.md "Bakiye ve iade", "Bayi
-- faturalaması", "Uzun askı"; 2026-12-17).
--
-- * Customer credit balance: an append-only ledger per customer and currency;
--   the balance is the sum of the entries and the API never lets it go below
--   zero. Overpayments, refunds credited to the balance, plan downgrade
--   credits and manual adjustments add to it; applying it to a new notice
--   writes a 'credit' payment row plus a negative 'applied' entry.
-- * payments.credited: the part of a payment above the remaining amount that
--   went to the balance (overpayment). The notice is paid by amount-credited.
-- * payment_refunds: refunds recorded against a payment. destination
--   'customer' (money returned) lowers the paid sum of the notice;
--   'balance' moves the money to the customer's balance and leaves the
--   notice's paid sum as it was.
-- * billing_invoice_paid(id): the one definition of "paid on this notice".
-- * Reseller billing: a per-reseller switch (default off = the panel bills, as
--   before), the reseller's own seller details, number prefix, counter and
--   plan prices. invoices.seller_id records who issued a notice (NULL = the
--   panel).
-- * billing_settings.long_suspension_days: admin alert after N days of a
--   billing suspension (0 = off). Nothing is ever deleted automatically.
-- No existing row changes meaning: credited defaults to 0, seller_id to NULL
-- and every reseller starts with billing off.
SET CONSTRAINTS ALL IMMEDIATE;

ALTER TABLE payments ADD COLUMN IF NOT EXISTS credited numeric(14,2) NOT NULL DEFAULT 0
  CHECK (credited >= 0 AND credited <= amount);

CREATE TABLE IF NOT EXISTS payment_refunds (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  payment_id  uuid NOT NULL REFERENCES payments(id) ON DELETE RESTRICT,
  invoice_id  uuid NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
  amount      numeric(14,2) NOT NULL CHECK (amount > 0),
  currency    text NOT NULL REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  destination text NOT NULL CHECK (destination IN ('balance','customer')),
  method      text NOT NULL CHECK (method ~ '^[a-z][a-z0-9_]{1,30}$'),
  reference   text NOT NULL DEFAULT '' CHECK (length(reference) <= 120),
  note        text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
  refunded_at timestamptz NOT NULL DEFAULT now(),
  recorded_by text REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payment_refunds_payment ON payment_refunds(payment_id);
CREATE INDEX IF NOT EXISTS payment_refunds_invoice ON payment_refunds(invoice_id);

CREATE TABLE IF NOT EXISTS billing_credit_entries (
  id              bigserial PRIMARY KEY,
  customer_id     text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  currency        text NOT NULL REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  amount          numeric(14,2) NOT NULL CHECK (amount <> 0),
  kind            text NOT NULL
                  CHECK (kind IN ('overpayment','refund','applied','manual_adjust','proration_credit')),
  invoice_id      uuid REFERENCES invoices(id) ON DELETE SET NULL,
  payment_id      uuid REFERENCES payments(id) ON DELETE SET NULL,
  refund_id       uuid REFERENCES payment_refunds(id) ON DELETE SET NULL,
  subscription_id uuid REFERENCES subscriptions(id) ON DELETE SET NULL,
  note            text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
  actor_id        text REFERENCES users(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS billing_credit_customer
  ON billing_credit_entries(customer_id, currency, created_at DESC);

CREATE OR REPLACE FUNCTION billing_invoice_paid(inv uuid) RETURNS numeric
LANGUAGE sql STABLE AS $$
  SELECT coalesce((SELECT sum(p.amount - p.credited) FROM payments p WHERE p.invoice_id = inv), 0)
       - coalesce((SELECT sum(r.amount) FROM payment_refunds r
                    WHERE r.invoice_id = inv AND r.destination = 'customer'), 0)
$$;

CREATE TABLE IF NOT EXISTS billing_reseller_settings (
  reseller_id     text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  -- Off: the panel bills this reseller's customers (the behaviour before 069).
  enabled         boolean NOT NULL DEFAULT false,
  company_name    text NOT NULL DEFAULT '' CHECK (length(company_name) <= 160),
  company_address text NOT NULL DEFAULT '' CHECK (length(company_address) <= 500),
  tax_office      text NOT NULL DEFAULT '' CHECK (length(tax_office) <= 80),
  tax_number      text NOT NULL DEFAULT '' CHECK (length(tax_number) <= 40),
  payment_info    text NOT NULL DEFAULT '' CHECK (length(payment_info) <= 1000),
  invoice_note    text NOT NULL DEFAULT '' CHECK (length(invoice_note) <= 500),
  invoice_prefix  text CHECK (invoice_prefix IS NULL OR invoice_prefix ~ '^[A-Z0-9]{1,8}$'),
  -- NULL = inherit the panel's billing_settings value.
  warn_days       integer CHECK (warn_days IS NULL OR warn_days BETWEEN 0 AND 60),
  suspend_days    integer CHECK (suspend_days IS NULL OR suspend_days BETWEEN 1 AND 120),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (NOT enabled OR invoice_prefix IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS billing_reseller_prefix
  ON billing_reseller_settings(invoice_prefix) WHERE invoice_prefix IS NOT NULL;

CREATE TABLE IF NOT EXISTS billing_reseller_counters (
  reseller_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  year        integer NOT NULL CHECK (year BETWEEN 2000 AND 9999),
  last        integer NOT NULL DEFAULT 0 CHECK (last >= 0),
  PRIMARY KEY (reseller_id, year)
);

CREATE TABLE IF NOT EXISTS billing_reseller_prices (
  reseller_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan_key    text NOT NULL REFERENCES service_plans(key) ON UPDATE CASCADE ON DELETE CASCADE,
  currency    text NOT NULL REFERENCES billing_currencies(code) ON UPDATE CASCADE,
  period      text NOT NULL CHECK (period IN ('monthly','yearly')),
  amount      numeric(14,2) NOT NULL CHECK (amount >= 0),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (reseller_id, plan_key, currency, period)
);

ALTER TABLE invoices ADD COLUMN IF NOT EXISTS seller_id text REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS invoices_seller ON invoices(seller_id) WHERE seller_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS invoices_issued ON invoices(issued_at) WHERE issued_at IS NOT NULL;

ALTER TABLE billing_settings ADD COLUMN IF NOT EXISTS long_suspension_days integer NOT NULL DEFAULT 30
  CHECK (long_suspension_days BETWEEN 0 AND 365);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON payment_refunds, billing_credit_entries,
      billing_reseller_settings, billing_reseller_counters, billing_reseller_prices TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE billing_credit_entries_id_seq TO controlapi;
    GRANT EXECUTE ON FUNCTION billing_invoice_paid(uuid) TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (69)
  ON CONFLICT (version) DO NOTHING;
