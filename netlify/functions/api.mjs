import { neon } from '@neondatabase/serverless';
import { SignJWT, importJWK } from 'jose';
import { createHash, timingSafeEqual, createPrivateKey, createPublicKey, randomInt, randomUUID } from 'node:crypto';
import { randomToken, sha256, hashPassword, verifyPassword } from './auth.mjs';

const json = (statusCode, body, extra = {}) => ({
  statusCode,
  headers: {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    ...extra
  },
  body: JSON.stringify(body)
});

const getDb = () => {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL_MISSING');
  return neon(process.env.DATABASE_URL);
};

const hash = value => createHash('sha256').update(String(value), 'utf8').digest('hex');

function parseBody(event) {
  try {
    return event.body ? JSON.parse(event.body) : {};
  } catch {
    return null;
  }
}

function header(event, name) {
  const headers = event.headers || {};
  const key = Object.keys(headers).find(k => k.toLowerCase() === name.toLowerCase());
  return key ? String(headers[key] || '') : '';
}

function bearer(event) {
  const authorization = header(event, 'authorization').replace(/^Bearer\s+/i, '').trim();
  if (authorization) return authorization;

  const cookie = header(event, 'cookie');
  const match = cookie.match(/(?:^|;\s*)ws_admin_session=([^;]+)/);
  if (!match) return '';
  try { return decodeURIComponent(match[1]); } catch { return ''; }
}

function secretMatches(provided, expected) {
  if (!provided || !expected) return false;
  const a = createHash('sha256').update(provided, 'utf8').digest();
  const b = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(a, b);
}

function cookie(token, maxAge = 28800) {
  return `ws_admin_session=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;
}

function validInstallationId(value) {
  return typeof value === 'string' &&
    /^[A-Za-z0-9._-]{8,128}$/.test(value.trim());
}

function requireSigningConfig() {
  if (!process.env.LICENSE_PRIVATE_JWK_JSON ||
      !process.env.LICENSE_ISSUER ||
      !process.env.LICENSE_AUDIENCE) {
    const error = new Error('LICENSE_SIGNING_NOT_CONFIGURED');
    error.code = 'LICENSE_SIGNING_NOT_CONFIGURED';
    throw error;
  }
}


function getPublicSigningJwk() {
  const raw = process.env.LICENSE_PRIVATE_JWK_JSON;

  if (!raw) {
    const error = new Error('LICENSE_SIGNING_NOT_CONFIGURED');
    error.code = 'LICENSE_SIGNING_NOT_CONFIGURED';
    throw error;
  }

  let jwk;
  try {
    jwk = JSON.parse(raw);
  } catch {
    const error = new Error('LICENSE_PRIVATE_JWK_INVALID');
    error.code = 'LICENSE_PRIVATE_JWK_INVALID';
    throw error;
  }

  if (
    !jwk ||
    typeof jwk !== 'object' ||
    Array.isArray(jwk) ||
    jwk.kty !== 'OKP' ||
    jwk.crv !== 'Ed25519' ||
    typeof jwk.d !== 'string' ||
    typeof jwk.x !== 'string' ||
    (jwk.alg && jwk.alg !== 'EdDSA') ||
    (jwk.use && jwk.use !== 'sig')
  ) {
    const error = new Error('LICENSE_PRIVATE_JWK_INVALID');
    error.code = 'LICENSE_PRIVATE_JWK_INVALID';
    throw error;
  }

  try {
    const privateKey = createPrivateKey({
      key: jwk,
      format: 'jwk'
    });

    const derived = createPublicKey(privateKey).export({
      format: 'jwk'
    });

    if (
      derived.kty !== 'OKP' ||
      derived.crv !== 'Ed25519' ||
      typeof derived.x !== 'string' ||
      derived.x !== jwk.x
    ) {
      throw new Error('PUBLIC_PRIVATE_KEY_MISMATCH');
    }

    return {
      kty: derived.kty,
      crv: derived.crv,
      x: derived.x,
      alg: 'EdDSA',
      use: 'sig',
      kid: 'wetosoft-license-1'
    };
  } catch {
    const error = new Error('LICENSE_PRIVATE_JWK_INVALID');
    error.code = 'LICENSE_PRIVATE_JWK_INVALID';
    throw error;
  }
}

function publicSigningKey() {
  return json(200, {
    publicJwk: getPublicSigningJwk()
  });
}

async function signLicense(license, tenant, plan, installationId) {
  requireSigningConfig();

  let jwk;
  try {
    jwk = JSON.parse(process.env.LICENSE_PRIVATE_JWK_JSON);
  } catch {
    const error = new Error('LICENSE_PRIVATE_JWK_INVALID');
    error.code = 'LICENSE_PRIVATE_JWK_INVALID';
    throw error;
  }

  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.d !== 'string' || typeof jwk.x !== 'string' || jwk.alg && jwk.alg !== 'EdDSA' || jwk.use && jwk.use !== 'sig') {
    const error = new Error('LICENSE_PRIVATE_JWK_INVALID');
    error.code = 'LICENSE_PRIVATE_JWK_INVALID';
    throw error;
  }

  let startsAtMs;
  let expiresAtMs;
  try {
    startsAtMs = new Date(license.starts_at).getTime();
    expiresAtMs = new Date(license.expires_at).getTime();
  } catch { /* validated below */ }
  if (!Number.isFinite(startsAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= startsAtMs) {
    const error = new Error('LICENSE_DATES_INVALID');
    error.code = 'LICENSE_DATES_INVALID';
    throw error;
  }

  const key = await importJWK(jwk, 'EdDSA');
  const now = Math.floor(Date.now() / 1000);
  // As consultas de ativação devolvem o id da licença como license_id (não id): aceitar ambos.
  const licenseId = license.id ?? license.license_id;
  if (!licenseId) {
    const error = new Error('LICENSE_ID_MISSING');
    error.code = 'LICENSE_ID_MISSING';
    throw error;
  }

  return new SignJWT({
    typ: 'WetoSoftLicense',
    tenantId: tenant.id,
    company: tenant.legal_name,
    email: tenant.email,
    plan: plan.code,
    licenseId,
    installationId,
    startsAt: new Date(license.starts_at).toISOString(),
    expiresAt: new Date(license.expires_at).toISOString(),
    features: license.features ?? {}
  })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'wetosoft-license-1' })
    .setIssuer(process.env.LICENSE_ISSUER)
    .setAudience(process.env.LICENSE_AUDIENCE)
    .setIssuedAt(now)
    .setNotBefore(Math.floor(startsAtMs / 1000))
    .setExpirationTime(Math.floor(expiresAtMs / 1000))
    .setJti(`${licenseId}:${installationId}`)
    .sign(key);
}

async function adminSession(event, roles = [], allowPasswordChange = false) {
  const token = bearer(event);
  if (!token) return null;

  const db = getDb();
  const rows = await db`
    SELECT u.id, u.username, u.display_name, u.email, u.role,
           u.must_change_password, u.temporary_password_expires_at
    FROM admin_sessions s
    JOIN admin_users u ON u.id = s.admin_user_id
    WHERE s.token_hash = ${sha256(token)}
      AND s.expires_at > now()
      AND u.active = true
    LIMIT 1
  `;

  if (!rows.length) return null;
  if (rows[0].must_change_password && !allowPasswordChange) return null;
  if (rows[0].temporary_password_expires_at && new Date(rows[0].temporary_password_expires_at).getTime() <= Date.now()) return null;
  if (roles.length && !roles.includes(rows[0].role)) {
    return { ...rows[0], _forbidden: true };
  }

  await db`
    UPDATE admin_sessions
    SET last_seen_at = now()
    WHERE token_hash = ${sha256(token)}
  `;

  return rows[0];
}

async function bootstrapAdmin(event) {
  const configured = process.env.ADMIN_BOOTSTRAP_SECRET;
  if (!configured) return json(503, { error: 'BOOTSTRAP_NOT_CONFIGURED' });

  if (!secretMatches(header(event, 'x-bootstrap-secret'), configured)) {
    return json(401, { error: 'INVALID_BOOTSTRAP_SECRET' });
  }

  const input = parseBody(event);
  if (!input?.username || !input?.password || !input?.displayName || !input?.email) {
    return json(400, { error: 'INVALID_REQUEST' });
  }

  const username = String(input.username).trim();
  const displayName = String(input.displayName).trim();
  const email = String(input.email).trim().toLowerCase();
  const password = String(input.password);

  if (!/^[A-Za-z0-9._-]{3,64}$/.test(username)) {
    return json(400, { error: 'INVALID_USERNAME' });
  }
  if (password.length < 12) {
    return json(400, { error: 'PASSWORD_TOO_SHORT' });
  }
  if (!displayName || displayName.length > 160 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return json(400, { error: 'INVALID_PROFILE' });
  }

  const db = getDb();
  const passwordHash = await hashPassword(password);
  const sessionToken = randomToken(32);
  const sessionHash = sha256(sessionToken);

  const rows = await db`
    WITH claimed AS (
      UPDATE admin_bootstrap
      SET claimed_at = now()
      WHERE id = 1
        AND claimed_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM admin_users)
      RETURNING id
    ),
    inserted AS (
      INSERT INTO admin_users(username, password_hash, role, display_name, email)
      SELECT ${username}, ${passwordHash}, 'SUPER_ADMIN_PRINCIPAL', ${displayName}, ${email}
      FROM claimed
      RETURNING id, username, display_name, email, role
    ),
    session_created AS (
      INSERT INTO admin_sessions(admin_user_id, token_hash, expires_at)
      SELECT id, ${sessionHash}, now() + interval '8 hours'
      FROM inserted
      RETURNING admin_user_id
    ),
    event_created AS (
      INSERT INTO license_events(event, metadata)
      SELECT 'ADMIN_BOOTSTRAP',
             ${JSON.stringify({ username })}::jsonb
      FROM inserted
      RETURNING id
    )
    SELECT id, username, role
    FROM inserted
  `;

  if (!rows.length) {
    return json(409, { error: 'BOOTSTRAP_ALREADY_COMPLETED' });
  }

  return json(201, {
    user: {
      id: rows[0].id,
      username: rows[0].username,
      displayName: rows[0].display_name,
      email: rows[0].email,
      role: rows[0].role,
      mustChangePassword: false
    },
    expiresIn: 28800
  }, { 'set-cookie': cookie(sessionToken) });
}

async function login(event) {
  const input = parseBody(event);
  if (!input?.username || typeof input.password !== 'string') {
    return json(400, { error: 'INVALID_REQUEST' });
  }

  const username = String(input.username).trim();
  if (!username) return json(400, { error: 'INVALID_REQUEST' });

  const db = getDb();
  const rows = await db`
    SELECT id, username, display_name, email, password_hash, role, must_change_password, temporary_password_expires_at
    FROM admin_users
    WHERE username = ${username}
      AND active = true
    LIMIT 1
  `;

  if (!rows.length || !(await verifyPassword(input.password, rows[0].password_hash))) {
    return json(401, { error: 'INVALID_CREDENTIALS' });
  }
  if (rows[0].temporary_password_expires_at && new Date(rows[0].temporary_password_expires_at).getTime() <= Date.now()) {
    return json(403, { error: 'TEMPORARY_PASSWORD_EXPIRED' });
  }

  const token = randomToken(32);
  const tokenHash = sha256(token);

  await db`
    WITH session_created AS (
      INSERT INTO admin_sessions(admin_user_id, token_hash, expires_at)
      VALUES (${rows[0].id}, ${tokenHash}, now() + interval '8 hours')
      RETURNING admin_user_id
    )
    INSERT INTO license_events(event, metadata)
    SELECT 'ADMIN_LOGIN',
           ${JSON.stringify({ adminUserId: rows[0].id, username: rows[0].username })}::jsonb
    FROM session_created
  `;

  return json(200, {
    expiresIn: 28800,
    user: {
      id: rows[0].id,
      username: rows[0].username,
      displayName: rows[0].display_name,
      email: rows[0].email,
      role: rows[0].role,
      mustChangePassword: Boolean(rows[0].must_change_password)
    }
  }, { 'set-cookie': cookie(token) });
}

async function logout(event) {
  const token = bearer(event);
  if (token) {
    const db = getDb();
    await db`
      DELETE FROM admin_sessions
      WHERE token_hash = ${sha256(token)}
    `;
  }

  return json(200, { ok: true }, {
    'set-cookie': cookie('', 0)
  });
}

async function adminMe(event) {
  const admin = await adminSession(event, [], true);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });

  return json(200, {
    user: {
      id: admin.id, username: admin.username, displayName: admin.display_name,
      email: admin.email, role: admin.role, mustChangePassword: Boolean(admin.must_change_password)
    }
  });
}

async function adminBootstrapStatus() {
  const db = getDb();
  const rows = await db`
    SELECT (claimed_at IS NOT NULL OR EXISTS (SELECT 1 FROM admin_users)) AS completed
    FROM admin_bootstrap
    WHERE id = 1
    LIMIT 1
  `;

  return json(200, { completed: Boolean(rows[0]?.completed) });
}

const ADMIN_ROLES = ['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN', 'ADMIN'];
const isPrincipal = admin => admin?.role === 'SUPER_ADMIN_PRINCIPAL';
const isSuperAdmin = admin => admin?.role === 'SUPER_ADMIN_PRINCIPAL' || admin?.role === 'SUPER_ADMIN';
const validEmail = value => typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const validUsername = value => typeof value === 'string' && /^[A-Za-z0-9._-]{3,64}$/.test(value);

async function adminListUsers(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!isSuperAdmin(admin)) return json(403, { error: 'FORBIDDEN' });
  const db = getDb();
  const rows = await db`
    SELECT id, username, display_name, email, role, active,
           must_change_password, created_at, updated_at
    FROM admin_users
    WHERE (${isPrincipal(admin)} OR role = 'ADMIN')
    ORDER BY created_at DESC
    LIMIT 300
  `;
  return json(200, { items: rows });
}

async function adminCreateUser(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!isSuperAdmin(admin)) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (!input || !input.username || !input.displayName || !input.email || !input.role) return json(400, { error: 'INVALID_REQUEST' });
  const username = String(input.username).trim();
  const displayName = String(input.displayName).trim();
  const email = String(input.email).trim().toLowerCase();
  const role = String(input.role).trim().toUpperCase();
  if (!validUsername(username)) return json(400, { error: 'INVALID_USERNAME' });
  if (!displayName || displayName.length > 160 || !validEmail(email)) return json(400, { error: 'INVALID_PROFILE' });
  if (!['ADMIN', 'SUPER_ADMIN'].includes(role)) return json(400, { error: 'INVALID_ROLE' });
  if (role === 'SUPER_ADMIN' && !isPrincipal(admin)) return json(403, { error: 'ONLY_PRINCIPAL_CAN_CREATE_SUPER_ADMIN' });

  const temporaryPassword = randomToken(18);
  const passwordHash = await hashPassword(temporaryPassword);
  const db = getDb();
  let rows;
  try {
    rows = await db`
      WITH inserted AS (
        INSERT INTO admin_users(
          username, password_hash, role, display_name, email,
          must_change_password, temporary_password_expires_at, created_by_admin_id
        ) VALUES (
          ${username}, ${passwordHash}, ${role}, ${displayName}, ${email},
          true, now() + interval '24 hours', ${admin.id}
        )
        RETURNING id, username, display_name, email, role, active, created_at
      ), audited AS (
        INSERT INTO license_events(event, metadata)
        SELECT 'ADMIN_USER_CREATED', ${JSON.stringify({ actorAdminId: admin.id, role })}::jsonb
        FROM inserted RETURNING id
      )
      SELECT * FROM inserted
    `;
  } catch (error) {
    if (error?.code === '23505') return json(409, { error: 'ADMIN_IDENTIFIER_ALREADY_EXISTS' });
    throw error;
  }
  if (!rows.length) return json(500, { error: 'ADMIN_CREATE_FAILED' });
  return json(201, { user: rows[0], temporaryPassword, temporaryPasswordExpiresIn: 86400, showTemporaryPasswordOnce: true });
}

async function adminResetUserPassword(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!isSuperAdmin(admin)) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (!input?.userId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(input.userId))) return json(400, { error: 'INVALID_USER_ID' });
  const temporaryPassword = randomToken(18);
  const passwordHash = await hashPassword(temporaryPassword);
  const db = getDb();
  const rows = await db`
    WITH target AS (
      SELECT id, role FROM admin_users WHERE id = ${input.userId} AND active = true
      FOR UPDATE
    ), changed AS (
      UPDATE admin_users u
      SET password_hash = ${passwordHash}, must_change_password = true,
          temporary_password_expires_at = now() + interval '24 hours', updated_at = now()
      FROM target t
      WHERE u.id = t.id
        AND ( ${isPrincipal(admin)} OR (t.role = 'ADMIN' AND isSuperAdmin(admin)) )
        AND t.role <> 'SUPER_ADMIN_PRINCIPAL'
      RETURNING u.id, u.username, u.role
    ), sessions_removed AS (
      DELETE FROM admin_sessions WHERE admin_user_id IN (SELECT id FROM changed) RETURNING id
    ), audited AS (
      INSERT INTO license_events(event, metadata)
      SELECT 'ADMIN_PASSWORD_RESET', ${JSON.stringify({ actorAdminId: admin.id })}::jsonb
      FROM changed RETURNING id
    )
    SELECT * FROM changed
  `;
  if (!rows.length) return json(404, { error: 'ADMIN_NOT_FOUND_OR_FORBIDDEN' });
  return json(200, { user: rows[0], temporaryPassword, temporaryPasswordExpiresIn: 86400, showTemporaryPasswordOnce: true });
}

async function adminChangeOwnPassword(event) {
  const admin = await adminSession(event, [], true);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  const input = parseBody(event);
  if (!input || typeof input.currentPassword !== 'string' || typeof input.newPassword !== 'string') return json(400, { error: 'INVALID_REQUEST' });
  if (input.newPassword.length < 12) return json(400, { error: 'PASSWORD_TOO_SHORT' });
  const db = getDb();
  const rows = await db`SELECT password_hash FROM admin_users WHERE id = ${admin.id} AND active = true LIMIT 1`;
  if (!rows.length || !(await verifyPassword(input.currentPassword, rows[0].password_hash))) return json(401, { error: 'INVALID_CURRENT_PASSWORD' });
  const nextHash = await hashPassword(input.newPassword);
  const token = bearer(event);
  await db`
    WITH changed AS (
      UPDATE admin_users SET password_hash = ${nextHash}, must_change_password = false,
        temporary_password_expires_at = NULL, updated_at = now()
      WHERE id = ${admin.id} RETURNING id
    ), removed AS (
      DELETE FROM admin_sessions
      WHERE admin_user_id = ${admin.id} AND token_hash <> ${sha256(token)}
      RETURNING id
    )
    INSERT INTO license_events(event, metadata)
    SELECT 'ADMIN_PASSWORD_CHANGED', ${JSON.stringify({ adminUserId: admin.id })}::jsonb FROM changed
  `;
  return json(200, { ok: true, mustChangePassword: false });
}

async function adminSetUserActive(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!isSuperAdmin(admin)) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  if (!input?.userId || !uuidPattern.test(String(input.userId)) || typeof input.active !== 'boolean') {
    return json(400, { error: 'INVALID_REQUEST' });
  }
  if (String(input.userId).toLowerCase() === String(admin.id).toLowerCase()) {
    return json(409, { error: 'SELF_STATUS_CHANGE_NOT_ALLOWED' });
  }
  const db = getDb();
  const rows = await db`
    WITH target AS (SELECT id, role FROM admin_users WHERE id = ${input.userId} FOR UPDATE),
    changed AS (
      UPDATE admin_users u SET active = ${input.active}, updated_at = now()
      FROM target t WHERE u.id = t.id AND t.role <> 'SUPER_ADMIN_PRINCIPAL'
        AND ( ${isPrincipal(admin)} OR t.role = 'ADMIN' )
      RETURNING u.id, u.username, u.role, u.active
    ), sessions_removed AS (
      DELETE FROM admin_sessions WHERE admin_user_id IN (SELECT id FROM changed) AND ${!input.active}
      RETURNING id
    ), audited AS (
      INSERT INTO license_events(event, metadata)
      SELECT ${input.active ? 'ADMIN_USER_REACTIVATED' : 'ADMIN_USER_SUSPENDED'},
        ${JSON.stringify({ actorAdminId: admin.id })}::jsonb FROM changed RETURNING id
    ) SELECT * FROM changed
  `;
  if (!rows.length) return json(404, { error: 'ADMIN_NOT_FOUND_OR_FORBIDDEN' });
  return json(200, { user: rows[0] });
}

/*
 * Activation is deliberately designed as:
 * 1. Read/validate the license data.
 * 2. Sign the token BEFORE consuming the code.
 * 3. Atomically claim the code + installation + event in one SQL statement.
 *
 * If signing fails, nothing is consumed.
 * If the HTTP response is lost after a successful claim, repeating the same
 * activation from the SAME installation returns a fresh valid token.
 * A different installation receives ACTIVATION_CODE_ALREADY_USED.
 */
async function activation(event) {
  const input = parseBody(event);

  if (
    !input ||
    typeof input.activationCode !== 'string' ||
    typeof input.installationId !== 'string'
  ) {
    return json(400, { error: 'INVALID_REQUEST' });
  }

  const activationCode = input.activationCode.trim().toUpperCase();
  const installationId = input.installationId.trim();

  if (!/^[A-Za-z0-9_-]{8,128}$/.test(activationCode)) {
    return json(400, { error: 'INVALID_ACTIVATION_CODE' });
  }

  if (!validInstallationId(installationId)) {
    return json(400, { error: 'INVALID_INSTALLATION_ID' });
  }

  const db = getDb();
  const codeHash = hash(activationCode);

  /*
   * First try an unused code. No mutation happens until the token has
   * successfully been signed.
   */
  const candidates = await db`
    SELECT
      ac.id AS activation_id,
      ac.license_id,
      l.tenant_id,
      l.starts_at,
      l.expires_at,
      l.status AS license_status,
      l.features,
      t.legal_name,
      t.email,
      t.status AS tenant_status,
      p.code AS plan_code
    FROM activation_codes ac
    JOIN licenses l ON l.id = ac.license_id
    JOIN tenants t ON t.id = l.tenant_id
    JOIN plans p ON p.id = l.plan_id
    WHERE ac.code_hash = ${codeHash}
      AND ac.status = 'UNUSED'
    LIMIT 1
  `;

  if (candidates.length) {
    const target = candidates[0];

    if (target.tenant_status === 'CLOSED') {
      return json(403, { error: 'TENANT_CLOSED' });
    }
    if (target.tenant_status !== 'ACTIVE') {
      return json(403, { error: 'TENANT_SUSPENDED' });
    }
    if (target.license_status === 'REVOKED') {
      return json(403, { error: 'LICENSE_REVOKED' });
    }
    if (target.license_status === 'SUSPENDED') {
      return json(403, { error: 'LICENSE_SUSPENDED' });
    }
    if (target.license_status !== 'ACTIVE') {
      return json(403, { error: 'LICENSE_NOT_ACTIVE' });
    }
    if (new Date(target.starts_at).getTime() > Date.now()) {
      return json(403, { error: 'LICENSE_NOT_STARTED' });
    }
    if (new Date(target.expires_at).getTime() <= Date.now()) {
      await db`
        UPDATE licenses
        SET status = 'EXPIRED', updated_at = now()
        WHERE id = ${target.license_id}
          AND status = 'ACTIVE'
      `;
      return json(403, { error: 'LICENSE_EXPIRED' });
    }

    let token;
    try {
      token = await signLicense(
        target,
        { id: target.tenant_id, legal_name: target.legal_name, email: target.email },
        { code: target.plan_code },
        installationId
      );
    } catch (error) {
      if (error.code === 'LICENSE_SIGNING_NOT_CONFIGURED' ||
          error.code === 'LICENSE_PRIVATE_JWK_INVALID') {
        return json(503, { error: 'LICENSE_SIGNING_NOT_CONFIGURED' });
      }
      throw error;
    }

    const claimed = await db`
      WITH claimed AS (
        UPDATE activation_codes
        SET
          status = 'ACTIVATED',
          activated_at = now(),
          installation_id = ${installationId}
        WHERE id = ${target.activation_id}
          AND status = 'UNUSED'
          AND EXISTS (
            SELECT 1
            FROM licenses l
            JOIN tenants t ON t.id = l.tenant_id
            WHERE l.id = ${target.license_id}
              AND l.status = 'ACTIVE'
              AND t.status = 'ACTIVE'
              AND l.starts_at <= now()
              AND l.expires_at > now()
          )
        RETURNING license_id
      ),
      installed AS (
        INSERT INTO installations(license_id, installation_id)
        SELECT license_id, ${installationId}
        FROM claimed
        ON CONFLICT (license_id, installation_id)
        DO UPDATE SET last_seen_at = now(), status = 'ACTIVE'
        RETURNING license_id
      )
      INSERT INTO license_events(
        license_id, tenant_id, installation_id, event, metadata
      )
      SELECT
        ${target.license_id},
        ${target.tenant_id},
        ${installationId},
        'ACTIVATED',
        ${JSON.stringify({ plan: target.plan_code })}::jsonb
      FROM installed
      RETURNING license_id
    `;

    if (!claimed.length) {
      return json(409, { error: 'ACTIVATION_CODE_ALREADY_USED' });
    }

    return json(200, {
      token,
      licenseId: target.license_id,
      tenantId: target.tenant_id,
      expiresAt: new Date(target.expires_at).toISOString()
    });
  }

  /*
   * Idempotent retry:
   * If the previous HTTP response was lost after the DB commit, the same
   * installation can safely retry and receive another signed token.
   */
  const used = await db`
    SELECT
      ac.status AS code_status,
      ac.installation_id,
      l.id,
      l.tenant_id,
      l.starts_at,
      l.expires_at,
      l.status AS license_status,
      l.features,
      t.legal_name,
      t.email,
      t.status AS tenant_status,
      p.code AS plan_code,
      i.status AS installation_status
    FROM activation_codes ac
    JOIN licenses l ON l.id = ac.license_id
    JOIN tenants t ON t.id = l.tenant_id
    JOIN plans p ON p.id = l.plan_id
    LEFT JOIN installations i
      ON i.license_id = l.id
     AND i.installation_id = ac.installation_id
    WHERE ac.code_hash = ${codeHash}
    LIMIT 1
  `;

  if (!used.length) {
    return json(404, { error: 'ACTIVATION_CODE_NOT_FOUND' });
  }

  const existing = used[0];

  if (existing.code_status === 'REVOKED') {
    return json(409, { error: 'ACTIVATION_CODE_REVOKED' });
  }

  if (existing.code_status === 'ACTIVATED' &&
      existing.installation_id === installationId) {
    if (existing.tenant_status === 'CLOSED') {
      return json(403, { error: 'TENANT_CLOSED' });
    }
    if (existing.tenant_status !== 'ACTIVE') {
      return json(403, { error: 'TENANT_SUSPENDED' });
    }
    if (existing.license_status === 'REVOKED') {
      return json(403, { error: 'LICENSE_REVOKED' });
    }
    if (existing.license_status === 'SUSPENDED') {
      return json(403, { error: 'LICENSE_SUSPENDED' });
    }
    if (existing.license_status !== 'ACTIVE') {
      return json(403, { error: 'LICENSE_NOT_ACTIVE' });
    }
    if (new Date(existing.starts_at).getTime() > Date.now()) {
      return json(403, { error: 'LICENSE_NOT_STARTED' });
    }
    if (new Date(existing.expires_at).getTime() <= Date.now()) {
      await db`
        UPDATE licenses
        SET status = 'EXPIRED', updated_at = now()
        WHERE id = ${existing.id}
          AND status = 'ACTIVE'
      `;
      return json(403, { error: 'LICENSE_EXPIRED' });
    }
    if (existing.installation_status !== 'ACTIVE') {
      return json(403, { error: 'INSTALLATION_NOT_ACTIVE' });
    }
    let token;
    try {
      token = await signLicense(
        existing,
        { id: existing.tenant_id, legal_name: existing.legal_name, email: existing.email },
        { code: existing.plan_code },
        installationId
      );
    } catch (error) {
      if (error.code === 'LICENSE_SIGNING_NOT_CONFIGURED' ||
          error.code === 'LICENSE_PRIVATE_JWK_INVALID') {
        return json(503, { error: 'LICENSE_SIGNING_NOT_CONFIGURED' });
      }
      throw error;
    }

    await db`
      UPDATE installations
      SET last_seen_at = now()
      WHERE license_id = ${existing.id}
        AND installation_id = ${installationId}
        AND status = 'ACTIVE'
    `;

    return json(200, {
      token,
      licenseId: existing.id,
      tenantId: existing.tenant_id,
      expiresAt: new Date(existing.expires_at).toISOString(),
      retry: true
    });
  }

  if (existing.code_status === 'ACTIVATED') {
    return json(409, { error: 'ACTIVATION_CODE_ALREADY_USED' });
  }

  return json(403, { error: 'LICENSE_NOT_ACTIVE' });
}

async function refresh(event) {
  const input = parseBody(event);

  if (
    !input?.licenseId ||
    typeof input.installationId !== 'string' ||
    !validInstallationId(input.installationId)
  ) {
    return json(400, { error: 'INVALID_REQUEST' });
  }

  const installationId = input.installationId.trim();
  const db = getDb();

  const rows = await db`
    SELECT
      l.id,
      l.tenant_id,
      l.starts_at,
      l.expires_at,
      l.status,
      l.features,
      t.legal_name,
      t.email,
      t.status AS tenant_status,
      p.code AS plan_code
    FROM licenses l
    JOIN tenants t ON t.id = l.tenant_id
    JOIN plans p ON p.id = l.plan_id
    JOIN installations i
      ON i.license_id = l.id
     AND i.installation_id = ${installationId}
     AND i.status = 'ACTIVE'
    WHERE l.id = ${input.licenseId}
    LIMIT 1
  `;

  if (!rows.length) {
    return json(404, { error: 'LICENSE_OR_INSTALLATION_NOT_FOUND' });
  }

  const license = rows[0];

  if (license.tenant_status === 'CLOSED') {
    return json(403, { error: 'TENANT_CLOSED' });
  }
  if (license.tenant_status !== 'ACTIVE') {
    return json(403, { error: 'TENANT_SUSPENDED' });
  }
  if (license.status === 'REVOKED') {
    return json(403, { error: 'LICENSE_REVOKED' });
  }
  if (license.status === 'SUSPENDED') {
    return json(403, { error: 'LICENSE_SUSPENDED' });
  }
  if (license.status !== 'ACTIVE') {
    return json(403, { error: 'LICENSE_NOT_ACTIVE' });
  }
  if (new Date(license.starts_at).getTime() > Date.now()) {
    return json(403, { error: 'LICENSE_NOT_STARTED' });
  }

  if (new Date(license.expires_at).getTime() <= Date.now()) {
    await db`
      UPDATE licenses
      SET status = 'EXPIRED', updated_at = now()
      WHERE id = ${license.id}
        AND status = 'ACTIVE'
    `;
    return json(403, { error: 'LICENSE_EXPIRED' });
  }

  let token;
  try {
    token = await signLicense(
      license,
      { id: license.tenant_id, legal_name: license.legal_name, email: license.email },
      { code: license.plan_code },
      installationId
    );
  } catch (error) {
    if (error.code === 'LICENSE_SIGNING_NOT_CONFIGURED' ||
        error.code === 'LICENSE_PRIVATE_JWK_INVALID') {
      return json(503, { error: 'LICENSE_SIGNING_NOT_CONFIGURED' });
    }
    throw error;
  }

  await db`
    WITH touched AS (
      UPDATE installations
      SET last_seen_at = now()
      WHERE license_id = ${license.id}
        AND installation_id = ${installationId}
        AND status = 'ACTIVE'
      RETURNING license_id
    )
    INSERT INTO license_events(
      license_id, tenant_id, installation_id, event
    )
    SELECT ${license.id}, ${license.tenant_id}, ${installationId}, 'REFRESHED'
    FROM touched
  `;

  return json(200, {
    token,
    licenseId: license.id,
    expiresAt: new Date(license.expires_at).toISOString()
  });
}

async function status(event) {
  const input = parseBody(event);

  if (
    !input?.licenseId ||
    typeof input.installationId !== 'string' ||
    !validInstallationId(input.installationId)
  ) {
    return json(400, { error: 'INVALID_REQUEST' });
  }

  const installationId = input.installationId.trim();
  const db = getDb();

  const rows = await db`
    SELECT
      l.id,
      l.tenant_id,
      l.starts_at,
      l.expires_at,
      l.status,
      t.legal_name,
      t.status AS tenant_status,
      p.code AS plan_code
    FROM licenses l
    JOIN tenants t ON t.id = l.tenant_id
    JOIN plans p ON p.id = l.plan_id
    JOIN installations i
      ON i.license_id = l.id
     AND i.installation_id = ${installationId}
     AND i.status = 'ACTIVE'
    WHERE l.id = ${input.licenseId}
    LIMIT 1
  `;

  if (!rows.length) return json(404, { error: 'NOT_FOUND' });

  const license = rows[0];

  let effectiveStatus = license.status;

  if (license.status === 'REVOKED') {
    effectiveStatus = 'REVOKED';
  } else if (license.status === 'SUSPENDED') {
    effectiveStatus = 'SUSPENDED';
  } else if (license.status === 'EXPIRED') {
    effectiveStatus = 'EXPIRED';
  } else if (license.tenant_status === 'CLOSED') {
    effectiveStatus = 'TENANT_CLOSED';
  } else if (license.tenant_status !== 'ACTIVE') {
    effectiveStatus = 'TENANT_SUSPENDED';
  } else if (new Date(license.starts_at).getTime() > Date.now()) {
    effectiveStatus = 'NOT_STARTED';
  } else if (new Date(license.expires_at).getTime() <= Date.now()) {
    await db`
      UPDATE licenses
      SET status = 'EXPIRED', updated_at = now()
      WHERE id = ${license.id}
        AND status = 'ACTIVE'
    `;
    effectiveStatus = 'EXPIRED';
  }

  if (effectiveStatus === 'ACTIVE') {
    await db`
      UPDATE installations
      SET last_seen_at = now()
      WHERE license_id = ${license.id}
        AND installation_id = ${installationId}
        AND status = 'ACTIVE'
    `;
  }

  return json(200, {
    licenseId: license.id,
    tenantId: license.tenant_id,
    company: license.legal_name,
    plan: license.plan_code,
    status: effectiveStatus,
    startsAt: new Date(license.starts_at).toISOString(),
    expiresAt: new Date(license.expires_at).toISOString(),
    serverTime: new Date().toISOString()
  });
}

async function adminCreateTenant(event) {
  const admin = await adminSession(event, ['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN']);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });

  const input = parseBody(event);
  if (!input?.legalName || !input?.email) {
    return json(400, { error: 'INVALID_REQUEST' });
  }

  const legalName = String(input.legalName).trim();
  const email = String(input.email).trim().toLowerCase();
  const nifInput = input.nif == null ? '' : String(input.nif).trim();
  const nif = nifInput ? nifInput.toUpperCase() : null;

  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!legalName || legalName.length > 200 || !email || email.length > 254 || !emailPattern.test(email)) {
    return json(400, { error: 'INVALID_REQUEST' });
  }
  if (nif && nif.length > 64) return json(400, { error: 'INVALID_NIF' });

  const db = getDb();
  /*
   * Serialize requests sharing either normalized email or NIF. The locks,
   * duplicate check and INSERT execute in one PostgreSQL statement/transaction.
   * This protects this API path without changing the existing Neon schema.
   */
  const rows = await db`
    WITH lock_keys AS MATERIALIZED (
      SELECT lock_key
      FROM (VALUES
        (${'tenant-email:' + email}),
        (${nif ? 'tenant-nif:' + nif : 'tenant-nif:none:' + email})
      ) AS keys(lock_key)
      ORDER BY lock_key
    ),
    acquired AS MATERIALIZED (
      SELECT pg_advisory_xact_lock(hashtextextended(lock_key, 0))
      FROM lock_keys
    ),
    duplicates AS MATERIALIZED (
      SELECT t.id
      FROM tenants t
      CROSS JOIN acquired
      WHERE lower(trim(t.email)) = ${email}
         OR (${nif}::text IS NOT NULL AND upper(trim(t.nif)) = ${nif})
      LIMIT 1
    ),
    inserted AS (
      INSERT INTO tenants(legal_name, email, nif)
      SELECT ${legalName}, ${email}, ${nif}
      WHERE NOT EXISTS (SELECT 1 FROM duplicates)
        AND (SELECT count(*) FROM acquired) >= 1
      RETURNING id, legal_name, email, nif, status
    )
    SELECT id, legal_name, email, nif, status, false AS duplicate
    FROM inserted
    UNION ALL
    SELECT NULL::uuid, NULL::text, NULL::text, NULL::text, NULL::text, true AS duplicate
    FROM duplicates
    WHERE NOT EXISTS (SELECT 1 FROM inserted)
  `;

  if (rows[0]?.duplicate) return json(409, { error: 'TENANT_ALREADY_EXISTS' });
  if (!rows.length) throw new Error('TENANT_CREATE_FAILED');
  const { duplicate, ...tenant } = rows[0];
  return json(201, tenant);
}

async function adminListTenants(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });

  const db = getDb();
  const rows = await db`
    SELECT id, legal_name, email, nif, status, created_at
    FROM tenants
    ORDER BY created_at DESC
    LIMIT 200
  `;

  return json(200, { items: rows });
}

// Alfabeto sem caracteres ambíguos (I, L, O, 0, 1) para o código poder ser ditado ou copiado à mão.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function readableActivationCode() {
  const group = () => Array.from({ length: 4 }, () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)]).join('');
  return `WS-${group()}-${group()}-${group()}-${group()}`;
}

async function adminCreateCode(event) {
  const admin = await adminSession(event, ['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN']);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });

  const input = parseBody(event);
  if (!input?.tenantId) return json(400, { error: 'TENANT_REQUIRED' });
  if (!input?.planCode) return json(400, { error: 'PLAN_REQUIRED' });
  if (!UUID_RE.test(String(input.tenantId))) return json(400, { error: 'TENANT_NOT_FOUND' });
  if (typeof input.paymentId !== 'string' || !UUID_RE.test(input.paymentId)) return json(400, { error: 'PAYMENT_REQUIRED' });

  const db = getDb();
  const plans = await db`
    SELECT id, code, duration_days, features
    FROM plans
    WHERE code = ${String(input.planCode).trim().toUpperCase()}
      AND active = true
      AND NOT COALESCE((features->>'bonus')::boolean, false)
    LIMIT 1
  `;
  if (!plans.length) return json(404, { error: 'PLAN_NOT_FOUND' });

  const tenants = await db`
    SELECT id, status
    FROM tenants
    WHERE id = ${input.tenantId}
    LIMIT 1
  `;
  if (!tenants.length) return json(404, { error: 'TENANT_NOT_FOUND' });
  if (tenants[0].status !== 'ACTIVE') {
    return json(409, { error: 'TENANT_NOT_ACTIVE' });
  }

  const plan = plans[0];
  const start = input.startsAt ? new Date(input.startsAt) : new Date();

  if (!Number.isFinite(start.getTime())) {
    return json(400, { error: 'INVALID_START_DATE' });
  }

  const expiry = new Date(start.getTime() + Number(plan.duration_days) * 86400000);
  const payErr = await checkPayment(db, input.paymentId, input.tenantId, plan.id);
  if (payErr) return payErr;
  const newLicenseId = randomUUID();
  const activationCode = readableActivationCode();
  const codeHash = hash(activationCode);

  /*
   * License + activation code + audit event are one database statement.
   * There is no partially-created license.
   */
  const rows = await db`
    WITH claim AS (
      UPDATE payments
      SET status = 'USED', used_at = now(), used_license_id = ${newLicenseId}
      WHERE id = ${input.paymentId} AND status = 'CONFIRMED'
        AND tenant_id = ${input.tenantId} AND plan_id = ${plan.id}
      RETURNING id
    ), new_license AS (
      INSERT INTO licenses(
        id, tenant_id, plan_id, starts_at, expires_at, features
      )
      SELECT
        ${newLicenseId},
        ${input.tenantId},
        ${plan.id},
        ${start.toISOString()},
        ${expiry.toISOString()},
        ${JSON.stringify(plan.features ?? {})}::jsonb
      FROM claim
      RETURNING id, tenant_id
    ),
    new_code AS (
      INSERT INTO activation_codes(code_hash, license_id)
      SELECT ${codeHash}, id
      FROM new_license
      RETURNING license_id
    ),
    event_created AS (
      INSERT INTO license_events(
        license_id, tenant_id, event, metadata
      )
      SELECT
        l.id,
        l.tenant_id,
        'CODE_CREATED',
        ${JSON.stringify({
          plan: plan.code,
          adminUserId: admin.id,
          paymentId: input.paymentId
        })}::jsonb
      FROM new_license l
      JOIN new_code c ON c.license_id = l.id
      RETURNING id
    )
    SELECT id FROM new_license
  `;

  if (!rows.length) {
    return json(409, { error: 'PAYMENT_NOT_AVAILABLE' });
  }

  return json(201, {
    licenseId: rows[0].id,
    activationCode,
    startsAt: start.toISOString(),
    expiresAt: expiry.toISOString()
  });
}

async function adminListLicenses(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });

  const db = getDb();
  const rows = await db`
    SELECT
      l.id,
      l.tenant_id,
      t.legal_name,
      p.code AS plan,
      l.starts_at,
      l.expires_at,
      l.status
    FROM licenses l
    JOIN tenants t ON t.id = l.tenant_id
    JOIN plans p ON p.id = l.plan_id
    ORDER BY l.created_at DESC
    LIMIT 200
  `;

  return json(200, { items: rows });
}

const EVENT_LABELS = {
  ADMIN_LOGIN: 'Início de sessão de administrador',
  ADMIN_BOOTSTRAP: 'Configuração inicial do sistema',
  ADMIN_PASSWORD_CHANGED: 'Palavra-passe alterada',
  ADMIN_USER_CREATED: 'Conta de administrador criada',
  CODE_CREATED: 'Código de activação gerado',
  ACTIVATED: 'Licença activada num dispositivo',
  REVOKED: 'Licença revogada',
  RENEWED: 'Licença renovada',
  EXTENDED: 'Licença prolongada',
  TRIAL_CREATED: 'Código de teste gerado',
};
const SYSTEM_VERSION = '1.9.0';

// Dados reais para a Visão geral: tudo vem de contagens na base de dados, nada é simulado.
async function adminOverview(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });

  const db = getDb();
  const [totals] = await db`
    SELECT
      (SELECT count(*) FROM tenants)::int AS tenants,
      (SELECT count(*) FROM tenants WHERE status = 'ACTIVE')::int AS tenants_active,
      (SELECT count(*) FROM licenses WHERE status = 'ACTIVE' AND expires_at > now() AND NOT COALESCE((features->>'trial')::boolean, false))::int AS licenses_active,
      (SELECT count(*) FROM licenses WHERE status = 'ACTIVE' AND expires_at > now() AND COALESCE((features->>'trial')::boolean, false))::int AS trials_active,
      (SELECT count(*) FROM licenses WHERE status = 'EXPIRED' OR (status = 'ACTIVE' AND expires_at <= now()))::int AS licenses_expired,
      (SELECT count(*) FROM licenses WHERE status = 'REVOKED')::int AS licenses_revoked,
      (SELECT count(*) FROM licenses)::int AS licenses_total,
      (SELECT count(*) FROM licenses WHERE status = 'ACTIVE' AND expires_at > now() AND expires_at <= now() + interval '30 days')::int AS expiring_30d,
      (SELECT count(*) FROM installations WHERE status = 'ACTIVE')::int AS installations_active,
      (SELECT count(*) FROM activation_codes WHERE status = 'UNUSED')::int AS codes_unused
  `;
  const byPlan = await db`
    SELECT p.code AS plan, p.name,
           count(*) FILTER (WHERE l.status = 'ACTIVE' AND l.expires_at > now())::int AS active,
           count(*) FILTER (WHERE l.status = 'EXPIRED' OR (l.status = 'ACTIVE' AND l.expires_at <= now()))::int AS expired,
           count(*) FILTER (WHERE l.status = 'REVOKED')::int AS revoked,
           count(l.id)::int AS total
    FROM plans p LEFT JOIN licenses l ON l.plan_id = p.id
    WHERE p.code <> 'BONUS_30'
    GROUP BY p.code, p.name, p.duration_days ORDER BY p.duration_days
  `;
  const monthly = await db`
    SELECT to_char(m, 'YYYY-MM') AS month,
           (SELECT count(*) FROM tenants t WHERE date_trunc('month', t.created_at) = m)::int AS tenants,
           (SELECT count(*) FROM licenses l WHERE date_trunc('month', l.created_at) = m)::int AS licenses
    FROM generate_series(date_trunc('month', now()) - interval '5 months', date_trunc('month', now()), interval '1 month') AS m
    ORDER BY m
  `;
  const recent = await recentEvents(db, 8);
  const [finance] = await db`
    SELECT
      COALESCE(sum(amount_kz) FILTER (WHERE status IN ('CONFIRMED','USED') AND date_trunc('month', confirmed_at) = date_trunc('month', now())), 0)::int AS revenue_month,
      COALESCE(sum(amount_kz) FILTER (WHERE status IN ('CONFIRMED','USED') AND date_trunc('year', confirmed_at) = date_trunc('year', now())), 0)::int AS revenue_year,
      count(*) FILTER (WHERE status IN ('CONFIRMED','USED') AND method <> 'COURTESY')::int AS confirmed,
      count(*) FILTER (WHERE status = 'PENDING')::int AS pending,
      count(*) FILTER (WHERE status = 'CONFIRMED')::int AS available
    FROM payments
  `;
  return json(200, { totals, byPlan, monthly, recent, finance, system: systemInfo() });
}

async function recentEvents(db, limit) {
  const rows = await db`
    SELECT e.id, e.event, e.created_at, t.legal_name, a.username AS admin_username
    FROM license_events e
    LEFT JOIN tenants t ON t.id = e.tenant_id
    LEFT JOIN admin_users a ON a.id::text = e.metadata->>'adminUserId'
    ORDER BY e.id DESC LIMIT ${limit}
  `;
  return rows.map((r) => ({
    id: String(r.id), event: r.event, label: EVENT_LABELS[r.event] || r.event,
    createdAt: r.created_at, tenant: r.legal_name || null, admin: r.admin_username || null,
  }));
}

async function adminEvents(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });
  const db = getDb();
  return json(200, { items: await recentEvents(db, 200) });
}

function systemInfo() {
  const ctx = process.env.CONTEXT || (process.env.NETLIFY_DEV ? 'dev' : 'unknown');
  return { version: SYSTEM_VERSION, environment: ctx === 'production' ? 'production' : ctx };
}

const MAX_EXTEND_DAYS = 90;

/*
 * Renovar e prolongar actuam sobre a MESMA licença (o cliente continua com o mesmo
 * dispositivo e actualiza sozinho). Base de cálculo: o maior entre agora e o fim actual,
 * para não perder dias quando se renova antes do fim nem oferecer dias quando já expirou.
 */
async function loadLicenseForChange(db, licenseId) {
  const rows = await db`
    SELECT l.id, l.tenant_id, l.status, l.expires_at, l.features, t.status AS tenant_status, t.legal_name
    FROM licenses l JOIN tenants t ON t.id = l.tenant_id
    WHERE l.id = ${licenseId} LIMIT 1
  `;
  return rows[0] || null;
}

function licenseChangeError(lic) {
  if (!lic) return json(404, { error: 'LICENSE_NOT_FOUND' });
  if (lic.status === 'REVOKED') return json(409, { error: 'LICENSE_REVOKED_CANNOT_CHANGE' });
  if (lic.status === 'SUSPENDED') return json(409, { error: 'LICENSE_SUSPENDED_CANNOT_CHANGE' });
  if (lic.tenant_status !== 'ACTIVE') return json(409, { error: 'TENANT_NOT_ACTIVE' });
  return null;
}

async function adminRenew(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (typeof input?.licenseId !== 'string' || !UUID_RE.test(input.licenseId)) return json(400, { error: 'INVALID_LICENSE_ID' });
  if (!input?.planCode) return json(400, { error: 'PLAN_REQUIRED' });
  if (typeof input.paymentId !== 'string' || !UUID_RE.test(input.paymentId)) return json(400, { error: 'PAYMENT_REQUIRED' });

  const db = getDb();
  const plans = await db`
    SELECT id, code, duration_days, features FROM plans
    WHERE code = ${String(input.planCode).trim().toUpperCase()} AND active = true
      AND NOT COALESCE((features->>'bonus')::boolean, false)
    LIMIT 1
  `;
  if (!plans.length) return json(404, { error: 'PLAN_NOT_FOUND' });
  const plan = plans[0];
  const lic = await loadLicenseForChange(db, input.licenseId);
  const err = licenseChangeError(lic);
  if (err) return err;
  const payErr = await checkPayment(db, input.paymentId, lic.tenant_id, plan.id);
  if (payErr) return payErr;

  const rows = await db`
    WITH claim AS (
      UPDATE payments
      SET status = 'USED', used_at = now(), used_license_id = ${lic.id}
      WHERE id = ${input.paymentId} AND status = 'CONFIRMED'
        AND tenant_id = ${lic.tenant_id} AND plan_id = ${plan.id}
        AND EXISTS (SELECT 1 FROM licenses WHERE id = ${lic.id} AND status IN ('ACTIVE','EXPIRED'))
      RETURNING id
    ), upd AS (
      UPDATE licenses
      SET expires_at = CASE WHEN COALESCE((features->>'trial')::boolean, false) THEN now() ELSE GREATEST(now(), expires_at) END
                       + make_interval(days => ${Number(plan.duration_days)}),
          status = 'ACTIVE', plan_id = ${plan.id}, features = ${JSON.stringify(plan.features ?? {})}::jsonb,
          updated_at = now()
      WHERE id = ${lic.id} AND status IN ('ACTIVE','EXPIRED') AND EXISTS (SELECT 1 FROM claim)
      RETURNING id, tenant_id, expires_at
    ), ev AS (
      INSERT INTO license_events(license_id, tenant_id, event, metadata)
      SELECT id, tenant_id, 'RENEWED',
             ${JSON.stringify({ plan: plan.code, days: Number(plan.duration_days), adminUserId: admin.id, paymentId: input.paymentId, previousExpiresAt: lic.expires_at })}::jsonb
      FROM upd RETURNING id
    )
    SELECT id, expires_at FROM upd
  `;
  if (!rows.length) return json(409, { error: 'PAYMENT_NOT_AVAILABLE' });
  return json(200, { licenseId: rows[0].id, expiresAt: new Date(rows[0].expires_at).toISOString() });
}

async function adminExtend(event) {
  const admin = await adminSession(event, ['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN']);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (typeof input?.licenseId !== 'string' || !UUID_RE.test(input.licenseId)) return json(400, { error: 'INVALID_LICENSE_ID' });
  const reason = typeof input?.reason === 'string' ? input.reason.trim() : '';
  if (reason.length < 5 || reason.length > 200) return json(400, { error: 'REASON_REQUIRED' });
  const bonus = input.bonus === true;

  const db = getDb();
  let days;
  if (bonus) {
    const bp = await db`SELECT duration_days FROM plans WHERE code = 'BONUS_30' AND active = true LIMIT 1`;
    if (!bp.length) return json(404, { error: 'PLAN_NOT_FOUND' });
    days = Number(bp[0].duration_days);
  } else {
    days = Number(input.days);
    if (!Number.isInteger(days) || days < 1 || days > MAX_EXTEND_DAYS) return json(400, { error: 'INVALID_DAYS' });
  }
  const lic = await loadLicenseForChange(db, input.licenseId);
  const err = licenseChangeError(lic);
  if (err) return err;
  if (bonus && lic.features?.trial === true) return json(409, { error: 'BONUS_NOT_FOR_TRIAL' });

  // Um bónus por licença: só volta a estar disponível depois de uma renovação (ou emissão) posterior ao último bónus.
  const rows = await db`
    WITH upd AS (
      UPDATE licenses l
      SET expires_at = GREATEST(now(), l.expires_at) + make_interval(days => ${days}),
          status = 'ACTIVE', updated_at = now()
      WHERE l.id = ${lic.id} AND l.status IN ('ACTIVE','EXPIRED')
        AND (${!bonus} OR NOT EXISTS (
          SELECT 1 FROM license_events b
          WHERE b.license_id = l.id AND b.event = 'EXTENDED' AND b.metadata->>'bonus' = 'true'
            AND b.id > COALESCE((SELECT max(r.id) FROM license_events r
                                 WHERE r.license_id = l.id AND r.event IN ('RENEWED','CODE_CREATED')), 0)
        ))
      RETURNING l.id, l.tenant_id, l.expires_at
    ), ev AS (
      INSERT INTO license_events(license_id, tenant_id, event, metadata)
      SELECT id, tenant_id, 'EXTENDED',
             ${JSON.stringify({ days, bonus, reason, adminUserId: admin.id, previousExpiresAt: lic.expires_at })}::jsonb
      FROM upd RETURNING id
    )
    SELECT id, expires_at FROM upd
  `;
  if (!rows.length) return json(409, { error: bonus ? 'BONUS_ALREADY_USED' : 'LICENSE_CHANGED_RETRY' });
  return json(200, { licenseId: rows[0].id, expiresAt: new Date(rows[0].expires_at).toISOString(), days });
}

const PAY_METHODS = ['TRANSFER', 'MULTICAIXA_EXPRESS', 'CASH', 'COURTESY'];
const SUPER_ROLES = ['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN'];

// Um pagamento só serve para uma emissão ou renovação: tem de estar confirmado, ser da mesma empresa e do mesmo plano.
async function checkPayment(db, paymentId, tenantId, planId) {
  const rows = await db`SELECT tenant_id, plan_id, status FROM payments WHERE id = ${paymentId} LIMIT 1`;
  const p = rows[0];
  if (!p) return json(404, { error: 'PAYMENT_NOT_FOUND' });
  if (p.tenant_id !== tenantId) return json(409, { error: 'PAYMENT_TENANT_MISMATCH' });
  if (p.plan_id !== planId) return json(409, { error: 'PAYMENT_PLAN_MISMATCH' });
  if (p.status === 'PENDING') return json(409, { error: 'PAYMENT_NOT_CONFIRMED' });
  if (p.status !== 'CONFIRMED') return json(409, { error: 'PAYMENT_NOT_AVAILABLE' });
  return null;
}

async function adminListPayments(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });
  const db = getDb();
  const rows = await db`
    SELECT p.id, p.tenant_id, t.legal_name, pl.code AS plan, p.amount_kz, p.method, p.reference, p.status,
           p.created_at, p.confirmed_at, p.used_at, c.username AS created_by, f.username AS confirmed_by
    FROM payments p
    JOIN tenants t ON t.id = p.tenant_id
    JOIN plans pl ON pl.id = p.plan_id
    LEFT JOIN admin_users c ON c.id = p.created_by_admin_id
    LEFT JOIN admin_users f ON f.id = p.confirmed_by_admin_id
    ORDER BY p.created_at DESC LIMIT 200
  `;
  return json(200, { items: rows });
}

async function adminCreatePayment(event) {
  const admin = await adminSession(event);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (!ADMIN_ROLES.includes(admin.role)) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (typeof input?.tenantId !== 'string' || !UUID_RE.test(input.tenantId)) return json(400, { error: 'TENANT_NOT_FOUND' });
  if (!input?.planCode) return json(400, { error: 'PLAN_REQUIRED' });
  const method = String(input.method || '').toUpperCase();
  if (!PAY_METHODS.includes(method)) return json(400, { error: 'INVALID_METHOD' });
  const isSuper = SUPER_ROLES.includes(admin.role);
  if (method === 'COURTESY' && !isSuper) return json(403, { error: 'FORBIDDEN' });
  const reference = typeof input.reference === 'string' ? input.reference.trim().slice(0, 120) : '';
  if (method !== 'COURTESY' && reference.length < 3) return json(400, { error: 'REFERENCE_REQUIRED' });
  if (method === 'COURTESY' && reference.length < 5) return json(400, { error: 'REASON_REQUIRED' });

  const db = getDb();
  const plans = await db`
    SELECT id, code, price_kz FROM plans
    WHERE code = ${String(input.planCode).trim().toUpperCase()} AND active = true
      AND NOT COALESCE((features->>'bonus')::boolean, false) LIMIT 1`;
  if (!plans.length) return json(404, { error: 'PLAN_NOT_FOUND' });
  const plan = plans[0];
  let amount = method === 'COURTESY' ? 0 : (input.amountKz == null ? plan.price_kz : Number(input.amountKz));
  if (!Number.isInteger(amount) || amount < 0 || amount > 100000000) return json(400, { error: 'INVALID_AMOUNT' });
  if (method !== 'COURTESY' && input.amountKz != null && !isSuper) return json(403, { error: 'FORBIDDEN' });
  if (method !== 'COURTESY' && amount === 0) return json(400, { error: 'INVALID_AMOUNT' });
  const confirmNow = (input.confirm === true || method === 'COURTESY') && isSuper;

  const tenants = await db`SELECT id, status FROM tenants WHERE id = ${input.tenantId} LIMIT 1`;
  if (!tenants.length) return json(404, { error: 'TENANT_NOT_FOUND' });
  if (tenants[0].status !== 'ACTIVE') return json(409, { error: 'TENANT_NOT_ACTIVE' });

  const rows = await db`
    INSERT INTO payments(tenant_id, plan_id, amount_kz, method, reference, status, created_by_admin_id, confirmed_by_admin_id, confirmed_at)
    VALUES (${input.tenantId}, ${plan.id}, ${amount}, ${method}, ${reference || null},
            ${confirmNow ? 'CONFIRMED' : 'PENDING'}, ${admin.id},
            ${confirmNow ? admin.id : null}, ${confirmNow ? new Date().toISOString() : null})
    RETURNING id, status
  `;
  return json(201, { id: rows[0].id, status: rows[0].status, amountKz: amount });
}

async function adminSetPayment(event, action) {
  const admin = await adminSession(event, SUPER_ROLES);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (typeof input?.paymentId !== 'string' || !UUID_RE.test(input.paymentId)) return json(400, { error: 'PAYMENT_NOT_FOUND' });
  const db = getDb();
  const rows = action === 'confirm'
    ? await db`UPDATE payments SET status = 'CONFIRMED', confirmed_by_admin_id = ${admin.id}, confirmed_at = now()
               WHERE id = ${input.paymentId} AND status = 'PENDING' RETURNING id, status`
    : await db`UPDATE payments SET status = 'CANCELLED'
               WHERE id = ${input.paymentId} AND status IN ('PENDING','CONFIRMED') RETURNING id, status`;
  if (!rows.length) return json(409, { error: 'PAYMENT_NOT_AVAILABLE' });
  return json(200, { id: rows[0].id, status: rows[0].status });
}

// Código de teste: 14 dias, sem pagamento, um por empresa. Os documentos emitidos no teste não têm valor fiscal (o cliente marca-os).
async function adminTrialCode(event) {
  const admin = await adminSession(event, SUPER_ROLES);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });
  const input = parseBody(event);
  if (typeof input?.tenantId !== 'string' || !UUID_RE.test(input.tenantId)) return json(400, { error: 'TENANT_NOT_FOUND' });

  const db = getDb();
  const plans = await db`SELECT id, code, duration_days, features FROM plans WHERE code = 'TRIAL_14' AND active = true LIMIT 1`;
  if (!plans.length) return json(404, { error: 'PLAN_NOT_FOUND' });
  const plan = plans[0];
  const tenants = await db`SELECT id, status FROM tenants WHERE id = ${input.tenantId} LIMIT 1`;
  if (!tenants.length) return json(404, { error: 'TENANT_NOT_FOUND' });
  if (tenants[0].status !== 'ACTIVE') return json(409, { error: 'TENANT_NOT_ACTIVE' });

  const start = new Date();
  const expiry = new Date(start.getTime() + Number(plan.duration_days) * 86400000);
  const activationCode = readableActivationCode();
  const codeHash = hash(activationCode);
  const newLicenseId = randomUUID();

  // A verificação de "já teve teste" e a criação são uma única instrução: não há corrida entre dois cliques.
  const rows = await db`
    WITH new_license AS (
      INSERT INTO licenses(id, tenant_id, plan_id, starts_at, expires_at, features)
      SELECT ${newLicenseId}, ${input.tenantId}, ${plan.id}, ${start.toISOString()}, ${expiry.toISOString()}, ${JSON.stringify(plan.features ?? {})}::jsonb
      WHERE NOT EXISTS (SELECT 1 FROM licenses WHERE tenant_id = ${input.tenantId} AND plan_id = ${plan.id})
        AND pg_try_advisory_xact_lock(hashtextextended(${'trial:' + input.tenantId}, 0))
      RETURNING id, tenant_id
    ), new_code AS (
      INSERT INTO activation_codes(code_hash, license_id) SELECT ${codeHash}, id FROM new_license RETURNING license_id
    ), ev AS (
      INSERT INTO license_events(license_id, tenant_id, event, metadata)
      SELECT id, tenant_id, 'TRIAL_CREATED', ${JSON.stringify({ plan: plan.code, adminUserId: admin.id })}::jsonb FROM new_license RETURNING id
    )
    SELECT id FROM new_license
  `;
  if (!rows.length) return json(409, { error: 'TRIAL_ALREADY_USED' });
  return json(201, { licenseId: rows[0].id, activationCode, startsAt: start.toISOString(), expiresAt: expiry.toISOString() });
}

async function adminRevoke(event) {
  const admin = await adminSession(event, ['SUPER_ADMIN_PRINCIPAL', 'SUPER_ADMIN']);
  if (!admin) return json(401, { error: 'UNAUTHORIZED' });
  if (admin._forbidden) return json(403, { error: 'FORBIDDEN' });

  const input = parseBody(event);
  if (typeof input?.licenseId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.licenseId)) {
    return json(400, { error: 'INVALID_LICENSE_ID' });
  }

  const db = getDb();

  const rows = await db`
    WITH revoked AS (
      UPDATE licenses
      SET status = 'REVOKED', updated_at = now()
      WHERE id = ${input.licenseId} AND status <> 'REVOKED'
      RETURNING id, tenant_id
    ),
    installations_revoked AS (
      UPDATE installations
      SET status = 'REVOKED'
      WHERE license_id IN (SELECT id FROM revoked)
      RETURNING license_id
    ),
    codes_revoked AS (
      UPDATE activation_codes
      SET status = 'REVOKED'
      WHERE license_id IN (SELECT id FROM revoked)
        AND status = 'UNUSED'
      RETURNING license_id
    )
    INSERT INTO license_events(
      license_id, tenant_id, event, metadata
    )
    SELECT
      id,
      tenant_id,
      'REVOKED',
      ${JSON.stringify({ adminUserId: admin.id })}::jsonb
    FROM revoked
    RETURNING license_id
  `;

  if (!rows.length) {
    const current = await db`SELECT status FROM licenses WHERE id = ${input.licenseId} LIMIT 1`;
    if (current.length && current[0].status === 'REVOKED') {
      return json(409, { error: 'LICENSE_ALREADY_REVOKED' });
    }
    return json(404, { error: 'LICENSE_NOT_FOUND' });
  }

  return json(200, { ok: true });
}

export const handler = async event => {
  try {
    if (event.httpMethod === 'OPTIONS') {
      return {
        statusCode: 204,
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET,POST,OPTIONS',
          'access-control-allow-headers': 'content-type,authorization,x-bootstrap-secret',
          'access-control-max-age': '86400'
        },
        body: ''
      };
    }

    const path = (event.path || '').replace(/\/+/g, '/');

    if (path.endsWith('/public-key')) {
      if (event.httpMethod !== 'GET') {
        return json(405, { error: 'METHOD_NOT_ALLOWED' }, { allow: 'GET, OPTIONS' });
      }
      return publicSigningKey();
    }

    if (path.endsWith('/auth/login') && event.httpMethod === 'POST') return login(event);
    if (path.endsWith('/auth/logout') && event.httpMethod === 'POST') return logout(event);
    if (path.endsWith('/admin/me') && event.httpMethod === 'GET') return adminMe(event);
    if (path.endsWith('/admin/bootstrap') && event.httpMethod === 'POST') return bootstrapAdmin(event);
    if (path.endsWith('/admin/bootstrap-status') && event.httpMethod === 'GET') return adminBootstrapStatus();
    if (path.endsWith('/admin/users') && event.httpMethod === 'GET') return adminListUsers(event);
    if (path.endsWith('/admin/users') && event.httpMethod === 'POST') return adminCreateUser(event);
    if (path.endsWith('/admin/users/reset-password') && event.httpMethod === 'POST') return adminResetUserPassword(event);
    if (path.endsWith('/admin/users/change-password') && event.httpMethod === 'POST') return adminChangeOwnPassword(event);
    if (path.endsWith('/admin/users/status') && event.httpMethod === 'POST') return adminSetUserActive(event);

    if (event.httpMethod !== 'POST' && event.httpMethod !== 'GET') {
      return json(405, { error: 'METHOD_NOT_ALLOWED' });
    }

    if (path.endsWith('/activation')) {
      if (event.httpMethod !== 'POST') return json(405, { error: 'METHOD_NOT_ALLOWED' }, { allow: 'POST, OPTIONS' });
      return activation(event);
    }
    if (path.endsWith('/license/refresh')) {
      if (event.httpMethod !== 'POST') return json(405, { error: 'METHOD_NOT_ALLOWED' }, { allow: 'POST, OPTIONS' });
      return refresh(event);
    }
    if (path.endsWith('/license/status')) {
      if (event.httpMethod !== 'POST') return json(405, { error: 'METHOD_NOT_ALLOWED' }, { allow: 'POST, OPTIONS' });
      return status(event);
    }
    if (path.endsWith('/admin/tenant') && event.httpMethod === 'POST') return adminCreateTenant(event);
    if (path.endsWith('/admin/tenants') && event.httpMethod === 'GET') return adminListTenants(event);
    if (path.endsWith('/admin/activation-code') && event.httpMethod === 'POST') return adminCreateCode(event);
    if (path.endsWith('/admin/licenses') && event.httpMethod === 'GET') return adminListLicenses(event);
    if (path.endsWith('/admin/license/renew') && event.httpMethod === 'POST') return adminRenew(event);
    if (path.endsWith('/admin/license/extend') && event.httpMethod === 'POST') return adminExtend(event);
    if (path.endsWith('/admin/payments') && event.httpMethod === 'GET') return adminListPayments(event);
    if (path.endsWith('/admin/payment') && event.httpMethod === 'POST') return adminCreatePayment(event);
    if (path.endsWith('/admin/payment/confirm') && event.httpMethod === 'POST') return adminSetPayment(event, 'confirm');
    if (path.endsWith('/admin/payment/cancel') && event.httpMethod === 'POST') return adminSetPayment(event, 'cancel');
    if (path.endsWith('/admin/trial-code') && event.httpMethod === 'POST') return adminTrialCode(event);
    if (path.endsWith('/admin/overview') && event.httpMethod === 'GET') return adminOverview(event);
    if (path.endsWith('/admin/events') && event.httpMethod === 'GET') return adminEvents(event);
    if (path.endsWith('/admin/license/revoke') && event.httpMethod === 'POST') return adminRevoke(event);

    return json(404, { error: 'NOT_FOUND' });
  } catch (error) {
    console.error('licensing-api-error', {
      code: error?.code,
      message: error?.message
    });

    if (error?.code === 'LICENSE_SIGNING_NOT_CONFIGURED') {
      return json(503, {
        error: 'LICENSE_SIGNING_NOT_CONFIGURED'
      });
    }

    if (error?.code === 'LICENSE_PRIVATE_JWK_INVALID') {
      return json(503, {
        error: 'LICENSE_PRIVATE_JWK_INVALID'
      });
    }

    return json(500, { error: 'INTERNAL_ERROR' });
  }
};
