BEGIN;

ALTER TABLE plans ADD COLUMN IF NOT EXISTS price_kz integer CHECK (price_kz IS NULL OR price_kz >= 0);

UPDATE plans SET price_kz = 17100 WHERE code = 'QUARTERLY';
UPDATE plans SET price_kz = 32400 WHERE code = 'SEMIANNUAL';
UPDATE plans SET price_kz = 59800 WHERE code = 'ANNUAL';
UPDATE plans SET price_kz = 0     WHERE code = 'BONUS_30';

CREATE TABLE IF NOT EXISTS payments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  plan_id uuid NOT NULL REFERENCES plans(id),
  amount_kz integer NOT NULL CHECK (amount_kz >= 0),
  method text NOT NULL CHECK (method IN ('TRANSFER','MULTICAIXA_EXPRESS','CASH','COURTESY')),
  reference text,
  status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','CONFIRMED','USED','CANCELLED')),
  created_by_admin_id uuid REFERENCES admin_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  confirmed_by_admin_id uuid REFERENCES admin_users(id),
  confirmed_at timestamptz,
  used_license_id uuid,
  used_at timestamptz,
  CHECK (method <> 'COURTESY' OR amount_kz = 0)
);
CREATE INDEX IF NOT EXISTS payments_tenant_status_idx ON payments(tenant_id, status);
CREATE INDEX IF NOT EXISTS payments_confirmed_at_idx ON payments(confirmed_at);

INSERT INTO schema_migrations(version) VALUES ('003_payments') ON CONFLICT DO NOTHING;
COMMIT;
