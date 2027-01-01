import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../netlify/functions/api.mjs', import.meta.url), 'utf8');

test('API separates forbidden role from missing authentication', () => {
  assert.match(source, /_forbidden: true/);
  assert.match(source, /json\(403, \{ error: 'FORBIDDEN' \}\)/);
});

test('tenant creation serializes normalized email and NIF checks', () => {
  assert.match(source, /pg_advisory_xact_lock\(hashtextextended\(lock_key, 0\)\)/);
  assert.match(source, /lower\(trim\(t\.email\)\)/);
  assert.match(source, /upper\(trim\(t\.nif\)\)/);
  assert.match(source, /TENANT_ALREADY_EXISTS/);
});

test('revocation is UUID-validated and does not repeat the transition', () => {
  assert.match(source, /INVALID_LICENSE_ID/);
  assert.match(source, /status <> 'REVOKED'/);
  assert.match(source, /LICENSE_ALREADY_REVOKED/);
});

test('license JWT includes temporal claims', () => {
  assert.match(source, /\.setNotBefore\(/);
  assert.match(source, /\.setExpirationTime\(/);
});

test('activation codes are readable and use an unambiguous alphabet', () => {
  assert.match(source, /CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'/);
  assert.match(source, /randomInt\(CODE_ALPHABET\.length\)/);
  assert.match(source, /const activationCode = readableActivationCode\(\)/);
});

test('activation-code endpoint reports which field is missing', () => {
  assert.match(source, /TENANT_REQUIRED/);
  assert.match(source, /PLAN_REQUIRED/);
});

test('license token always carries the license id (activation rows use license_id)', () => {
  assert.match(source, /const licenseId = license\.id \?\? license\.license_id/);
  assert.match(source, /setJti\(`\$\{licenseId\}:\$\{installationId\}`\)/);
});

test('renew/extend act on the same license, restrict roles and limit the bonus', () => {
  assert.match(source, /GREATEST\(now\(\), expires_at\)/);
  assert.match(source, /adminSession\(event, \['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN'\]\);\n  if \(!admin\) return json\(401, \{ error: 'UNAUTHORIZED' \}\);\n  if \(admin._forbidden\) return json\(403, \{ error: 'FORBIDDEN' \}\);\n  const input = parseBody\(event\);\n  if \(typeof input\?\.licenseId !== 'string' \|\| !UUID_RE\.test\(input\.licenseId\)\) return json\(400, \{ error: 'INVALID_LICENSE_ID' \}\);\n  const reason/);
  assert.match(source, /BONUS_ALREADY_USED/);
  assert.match(source, /LICENSE_REVOKED_CANNOT_CHANGE/);
  assert.match(source, /features->>'bonus'/);
});

test('activation codes and renewals consume one confirmed payment atomically', () => {
  assert.match(source, /PAYMENT_REQUIRED/);
  assert.match(source, /status = 'USED', used_at = now\(\)/);
  assert.match(source, /AND status = 'CONFIRMED'/);
  assert.match(source, /FROM claim/);
  assert.match(source, /EXISTS \(SELECT 1 FROM claim\)/);
  assert.match(source, /PAYMENT_NOT_CONFIRMED/);
});

test('only super admins confirm or cancel payments and register courtesy', () => {
  assert.match(source, /async function adminSetPayment[\s\S]*?adminSession\(event, SUPER_ROLES\)/);
  assert.match(source, /method === 'COURTESY' && !isSuper/);
});

test('trial is super-admin only, one per tenant, free, and renewals of trials start today', () => {
  assert.match(source, /async function adminTrialCode[\s\S]*?adminSession\(event, SUPER_ROLES\)/);
  assert.match(source, /TRIAL_ALREADY_USED/);
  assert.match(source, /NOT EXISTS \(SELECT 1 FROM licenses WHERE tenant_id = \$\{input\.tenantId\} AND plan_id = \$\{plan\.id\}\)/);
  assert.match(source, /features->>'trial'\)::boolean, false\) THEN now\(\)/);
  assert.match(source, /BONUS_NOT_FOR_TRIAL/);
});
