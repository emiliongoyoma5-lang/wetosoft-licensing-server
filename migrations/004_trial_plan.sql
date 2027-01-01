BEGIN;
INSERT INTO plans(code, name, duration_days, features, active, price_kz)
SELECT 'TRIAL_14', 'Teste 14 dias', 14, '{"all":true,"trial":true,"bonus":true}'::jsonb, true, 0
WHERE NOT EXISTS (SELECT 1 FROM plans WHERE code = 'TRIAL_14');
-- Também na produção: o plano de bónus usado em "Prolongar".
INSERT INTO plans(code, name, duration_days, features, active, price_kz)
SELECT 'BONUS_30', 'Bónus 30 dias', 30, '{"all":true,"bonus":true}'::jsonb, true, 0
WHERE NOT EXISTS (SELECT 1 FROM plans WHERE code = 'BONUS_30');
INSERT INTO schema_migrations(version) VALUES ('004_trial_plan') ON CONFLICT DO NOTHING;
COMMIT;
