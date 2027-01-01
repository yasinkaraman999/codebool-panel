-- Plan changes inside an already billed period (docs/billing.md "Plan
-- değişikliği farkı").
--
-- The price charged for the rest of a billed period used to be guessed from
-- today's settings and price list. Each row is one change of that price:
--   period_invoice_id  the renewal notice of the period,
--   source_invoice_id  the notice the money was asked on: the plan-difference
--                      notice of an upgrade (price_delta > 0), or the notice a
--                      downgrade gives money back from (price_delta < 0),
--   credit             tax included credit of a downgrade. It reaches the
--                      customer's balance only while the source notice is paid.
-- Charged price of a period = first line of the renewal notice + sum(price_delta).
-- A new table only: no existing row is read or changed.
CREATE TABLE IF NOT EXISTS billing_plan_adjustments (
  id                bigserial PRIMARY KEY,
  period_invoice_id uuid NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
  source_invoice_id uuid NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
  price_delta       numeric(14,2) NOT NULL CHECK (price_delta <> 0),
  credit            numeric(14,2) NOT NULL DEFAULT 0 CHECK (credit >= 0),
  created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS billing_plan_adjustments_period
  ON billing_plan_adjustments(period_invoice_id);
CREATE INDEX IF NOT EXISTS billing_plan_adjustments_source
  ON billing_plan_adjustments(source_invoice_id);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON billing_plan_adjustments TO controlapi;
    GRANT USAGE, SELECT ON SEQUENCE billing_plan_adjustments_id_seq TO controlapi;
  END IF;
END $$;

INSERT INTO schema_migrations(version) VALUES (77)
  ON CONFLICT (version) DO NOTHING;
