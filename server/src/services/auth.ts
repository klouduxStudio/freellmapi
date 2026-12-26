import crypto from 'crypto';
import { getDb } from '../db/index.js';
import { deriveSessionSigningKey } from '../lib/crypto.js';
import { hashPassword, verifyPassword } from '../lib/password.js';

// Dashboard authentication: email + password accounts with session tokens.
// Distinct from the unified API key, which authenticates the /v1 proxy
// for apps — this gates the /api/* admin surface for the human operator (#35).
//
// Session tokens are stateless and HMAC-signed (see mintSessionToken below),
// not only opaque rows in the SQLite `sessions` table. On hosts with
// ephemeral per-instance storage (e.g. Vercel containers) every instance
// initializes a fresh database — declarative config reseeds the admin
// account, unified key and provider keys on boot, but not sessions — so an
// opaque token minted on one instance was unknown to the next and the
// operator was logged out repeatedly. A signed token validates on any
// instance that shares the same ENCRYPTION_KEY. The DB row is still written
// (hash only) so OIDC reauth stamping and legacy opaque tokens keep working.
//
// Revocation tradeoff, deliberately accepted: a stateless token cannot be
// revoked everywhere. deleteSession() denylists the token hash in memory so
// logout takes effect immediately on the instance that processed it, but a
// copied token remains valid until expiry on other instances, and password
// change/reset (which delete the DB rows) likewise cannot revoke signed
// tokens already issued elsewhere. Rotating ENCRYPTION_KEY invalidates all
// of them. The 30-day TTL bounds the exposure.

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const OIDC_REAUTH_WINDOW_MS = 5 * 60 * 1000; // 5 minutes

export type AuthSource = 'password' | 'oidc' | 'desktop';

export interface SessionUser {
  userId: number;
  email: string;
  authSource: AuthSource;
  hasLocalPassword: boolean;
  reauthenticatedAtMs: number | null;
}

export function hashSessionToken(s: string): string {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function sha256(s: string): string {
  return hashSessionToken(s);
}

export function isSessionRecentlyReauthenticated(session: SessionUser, now = Date.now()): boolean {
  return session.authSource === 'oidc'
    && session.reauthenticatedAtMs != null
    && now - session.reauthenticatedAtMs <= OIDC_REAUTH_WINDOW_MS;
}

export function sessionReauthenticatedUntilMs(session: SessionUser, now = Date.now()): number | null {
  if (!isSessionRecentlyReauthenticated(session, now)) return null;
  return session.reauthenticatedAtMs! + OIDC_REAUTH_WINDOW_MS;
}

/** The one spelling of an address the DB is keyed on. Exported so callers that
 *  bucket by email (the login throttle in routes/auth.ts) key on exactly what
 *  verifyCredentials will look up — keying on anything else lets a padded
 *  address authenticate against the real row while landing in its own bucket. */
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function userCount(): number {
  const row = getDb().prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number };
  return row.c;
}

/** Create a user. Throws { code: 'email_taken' } if the email already exists. */
export function createUser(email: string, password: string): SessionUser {
  const db = getDb();
  const normalized = normalizeEmail(email);
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalized);
  if (existing) {
    const err = new Error('An account with that email already exists') as any;
    err.code = 'email_taken';
    throw err;
  }
  const result = db.prepare('INSERT INTO users (email, password_hash, has_local_password) VALUES (?, ?, 1)')
    .run(normalized, hashPassword(password));
  return {
    userId: Number(result.lastInsertRowid),
    email: normalized,
    authSource: 'password',
    hasLocalPassword: true,
    reauthenticatedAtMs: null,
  };
}

/** Create a passwordless user provisioned via OIDC (#2008). Stores a random
 *  unusable password hash so NOT NULL holds while has_local_password=0 blocks
 *  password sign-in and password-change endpoints. */
export function createPasswordlessUser(email: string): SessionUser {
  const db = getDb();
  const normalized = normalizeEmail(email);
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalized);
  if (existing) {
    const err = new Error('An account with that email already exists') as any;
    err.code = 'email_taken';
    throw err;
  }
  const randomSecret = crypto.randomBytes(32).toString('hex');
  const result = db.prepare('INSERT INTO users (email, password_hash, has_local_password) VALUES (?, ?, 0)')
    .run(normalized, hashPassword(randomSecret));
  return {
    userId: Number(result.lastInsertRowid),
    email: normalized,
    authSource: 'oidc',
    hasLocalPassword: false,
    reauthenticatedAtMs: null,
  };
}

/** Verify credentials. Returns the user on success, null on failure. */
export function verifyCredentials(email: string, password: string): SessionUser | null {
  const db = getDb();
  const row = db.prepare('SELECT id, email, password_hash, has_local_password FROM users WHERE email = ?')
    .get(normalizeEmail(email)) as { id: number; email: string; password_hash: string; has_local_password: number } | undefined;
  if (!row || row.has_local_password === 0) return null;
  if (!verifyPassword(password, row.password_hash)) return null;
  return {
    userId: row.id,
    email: row.email,
    authSource: 'password',
    hasLocalPassword: true,
    reauthenticatedAtMs: null,
  };
}

/** Desktop app only: a session for the install's account, creating the hidden
 *  machine account (`desktop@localhost`, random password nobody knows) on first
 *  run. The desktop window gets this over IPC; a browser tab on the same
 *  machine gets it from POST /api/auth/desktop-session (routes/auth.ts). */
export function desktopSessionToken(): string {
  if (userCount() === 0) {
    createUser('desktop@localhost', crypto.randomBytes(24).toString('hex'));
  }
  const first = getDb().prepare('SELECT id FROM users ORDER BY id ASC LIMIT 1').get() as { id: number };
  return createSession(first.id, 'desktop');
}

const SESSION_TOKEN_VERSION = 'v1';

interface SessionTokenPayload {
  /** user id */
  sub: number;
  email: string;
  /** auth source */
  src: AuthSource;
  /** issued-at, ms since epoch */
  iat: number;
  /** expiry, ms since epoch */
  exp: number;
  /** random id so concurrent sessions for one user are distinct tokens */
  jti: string;
}

function base64url(data: Buffer | string): string {
  return Buffer.from(data).toString('base64url');
}

function signSessionPayload(payloadPart: string): string {
  return crypto.createHmac('sha256', deriveSessionSigningKey())
    .update(`${SESSION_TOKEN_VERSION}.${payloadPart}`)
    .digest('base64url');
}

/** Mint a stateless signed token: `v1.<base64url(payload)>.<base64url(HMAC)>`.
 *  The payload is readable by whoever holds the token (it carries only the
 *  user id, email, auth source and timestamps — no secrets); the HMAC,
 *  keyed by a key derived from ENCRYPTION_KEY, is what makes it unforgeable. */
function mintSessionToken(userId: number, email: string, authSource: AuthSource, expiresAtMs: number): string {
  const payload: SessionTokenPayload = {
    sub: userId,
    email,
    src: authSource,
    iat: Date.now(),
    exp: expiresAtMs,
    jti: crypto.randomBytes(16).toString('hex'),
  };
  const payloadPart = base64url(JSON.stringify(payload));
  return `${SESSION_TOKEN_VERSION}.${payloadPart}.${signSessionPayload(payloadPart)}`;
}

/** Verify and decode a v1 token, or null if malformed, forged or expired. */
function parseSessionToken(token: string): SessionTokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== SESSION_TOKEN_VERSION) return null;
  const [, payloadPart, signaturePart] = parts;
  const expected = Buffer.from(signSessionPayload(payloadPart), 'base64url');
  let actual: Buffer;
  try {
    actual = Buffer.from(signaturePart, 'base64url');
  } catch {
    return null;
  }
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (typeof payload !== 'object' || payload === null) return null;
  const p = payload as Partial<SessionTokenPayload>;
  if (typeof p.sub !== 'number' || !Number.isInteger(p.sub)) return null;
  if (typeof p.email !== 'string' || !p.email) return null;
  if (p.src !== 'password' && p.src !== 'oidc' && p.src !== 'desktop') return null;
  if (typeof p.iat !== 'number' || typeof p.exp !== 'number') return null;
  if (p.exp < Date.now()) return null;
  return p as SessionTokenPayload;
}

// Bounded in-memory denylist of logged-out token hashes -> expiry ms, so
// logout takes effect immediately on this instance even though the signed
// token would otherwise stay valid until expiry. Other instances never see
// this list — see the revocation tradeoff at the top of the file.
const MAX_DENYLISTED_TOKENS = 10_000;
const sessionDenylist = new Map<string, number>();

function denylistToken(token: string, expiresAtMs: number): void {
  const now = Date.now();
  for (const [hash, exp] of sessionDenylist) {
    if (exp < now) sessionDenylist.delete(hash);
  }
  sessionDenylist.set(sha256(token), expiresAtMs);
  while (sessionDenylist.size > MAX_DENYLISTED_TOKENS) {
    const oldest = sessionDenylist.keys().next().value;
    if (oldest === undefined) break;
    sessionDenylist.delete(oldest);
  }
}

function isDenylisted(token: string): boolean {
  const exp = sessionDenylist.get(sha256(token));
  if (exp === undefined) return false;
  if (exp < Date.now()) {
    sessionDenylist.delete(sha256(token));
    return false;
  }
  return true;
}

/** Test hook. */
export function clearSessionDenylistForTests(): void {
  sessionDenylist.clear();
}

/** Mint a session and return the raw token (only the hash is persisted).
 *  The token is stateless/signed so it validates on any instance sharing
 *  ENCRYPTION_KEY; the DB row is still inserted so OIDC reauth stamping
 *  (stampSessionReauthenticated) and session bookkeeping keep working.
 *  There is no single-active-session restriction: minting a session never
 *  deletes the user's other sessions. */
export function createSession(userId: number, authSource: AuthSource = 'password'): string {
  const db = getDb();
  const user = db.prepare('SELECT email FROM users WHERE id = ?').get(userId) as { email: string } | undefined;
  if (!user) throw new Error(`Cannot create a session for unknown user id ${userId}`);
  const expiresAtMs = Date.now() + SESSION_TTL_MS;
  const token = mintSessionToken(userId, user.email, authSource, expiresAtMs);
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at_ms, auth_source) VALUES (?, ?, ?, ?)')
    .run(sha256(token), userId, expiresAtMs, authSource);
  return token;
}

/** Mark an active session as freshly re-authenticated via OIDC step-up (#2008). */
export function stampSessionReauthenticated(tokenHash: string, now = Date.now()): boolean {
  const result = getDb().prepare(`
    UPDATE sessions
       SET reauthenticated_at_ms = ?
     WHERE token_hash = ?
       AND expires_at_ms > ?
  `).run(now, tokenHash, now);
  return result.changes > 0;
}

/** Resolve a session token to its user, or null if missing/expired/forged.
 *  Signed v1 tokens validate without a sessions-table row (the fresh-instance
 *  case); legacy opaque tokens fall back to the DB lookup as before. */
export function validateSession(token: string | undefined | null): SessionUser | null {
  if (!token) return null;
  if (isDenylisted(token)) return null;
  const db = getDb();

  if (token.startsWith(`${SESSION_TOKEN_VERSION}.`)) {
    const payload = parseSessionToken(token);
    if (!payload) return null;
    // The account must still exist here with the same id and email. On an
    // ephemeral host the declarative config reseeds the admin as id 1 with
    // the same email on every instance, so this holds across instances —
    // and a deleted or email-changed account stops validating.
    const user = db.prepare('SELECT id, email, has_local_password FROM users WHERE id = ?')
      .get(payload.sub) as { id: number; email: string; has_local_password: number } | undefined;
    if (!user || user.email !== payload.email) return null;
    // Merge OIDC reauth state from the DB row when this instance has one.
    const row = db.prepare('SELECT reauthenticated_at_ms FROM sessions WHERE token_hash = ?')
      .get(sha256(token)) as { reauthenticated_at_ms: number | null } | undefined;
    return {
      userId: user.id,
      email: user.email,
      authSource: payload.src,
      hasLocalPassword: user.has_local_password !== 0,
      reauthenticatedAtMs: row?.reauthenticated_at_ms ?? null,
    };
  }

  const row = db.prepare(`
    SELECT s.user_id, s.expires_at_ms, s.auth_source, s.reauthenticated_at_ms, u.email, u.has_local_password
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(sha256(token)) as {
    user_id: number;
    expires_at_ms: number;
    auth_source: string;
    reauthenticated_at_ms: number | null;
    email: string;
    has_local_password: number;
  } | undefined;
  if (!row) return null;
  if (row.expires_at_ms < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
    return null;
  }
  const authSource: AuthSource = row.auth_source === 'oidc' || row.auth_source === 'desktop'
    ? row.auth_source
    : 'password';
  return {
    userId: row.user_id,
    email: row.email,
    authSource,
    hasLocalPassword: row.has_local_password !== 0,
    reauthenticatedAtMs: row.reauthenticated_at_ms ?? null,
  };
}

export function deleteSession(token: string | undefined | null): void {
  if (!token) return;
  // Denylist first so the signed token stops validating on this instance
  // immediately; the DB row deletion alone would not achieve that, since
  // v1 validation does not require the row. Other instances cannot be
  // reached — see the revocation tradeoff at the top of the file.
  const payload = token.startsWith(`${SESSION_TOKEN_VERSION}.`) ? parseSessionToken(token) : null;
  denylistToken(token, payload?.exp ?? Date.now() + SESSION_TTL_MS);
  getDb().prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
}

// Wrong-password strikes against a signed-in session, shared by every endpoint
// that re-asks for the dashboard password: change-email, change-password, key
// export and key reveal (#1885). A stolen session token must not be usable as an
// unlimited password oracle, so the third wrong password in a row ends the
// session and the caller has to log in again, where the per-email login
// lockout applies.
export const MAX_REAUTH_STRIKES = 3;
const reauthStrikes = new Map<number, number>();

/** Count a wrong re-entered password. Returns true when this strike ended the
 * session (the token is deleted), false when the caller may retry. */
export function recordReauthFailure(userId: number, token: string | undefined | null): boolean {
  const strikes = (reauthStrikes.get(userId) ?? 0) + 1;
  if (strikes >= MAX_REAUTH_STRIKES) {
    reauthStrikes.delete(userId);
    deleteSession(token);
    return true;
  }
  reauthStrikes.set(userId, strikes);
  return false;
}

export function clearReauthFailures(userId: number): void {
  reauthStrikes.delete(userId);
}

/** Test hook. */
export function resetReauthFailures(): void {
  reauthStrikes.clear();
}

/** Update the email of the authenticated user after verifying the current password. Throws { code: 'email_taken' } on conflict. */
export function updateEmail(userId: number, currentPassword: string, newEmail: string): boolean {
  const db = getDb();
  const row = db.prepare('SELECT password_hash, has_local_password FROM users WHERE id = ?')
    .get(userId) as { password_hash: string; has_local_password: number } | undefined;
  if (!row || row.has_local_password === 0) return false;
  if (!verifyPassword(currentPassword, row.password_hash)) return false;

  const normalized = normalizeEmail(newEmail);
  const existing = db.prepare('SELECT id FROM users WHERE email = ? AND id != ?').get(normalized, userId);
  if (existing) {
    const err = new Error('An account with that email already exists') as any;
    err.code = 'email_taken';
    throw err;
  }
  db.prepare('UPDATE users SET email = ? WHERE id = ?').run(normalized, userId);
  // Keep sessions alive; the new email will be reflected on the next validateSession call.
  return true;
}

/** Update the password of the authenticated user after verifying the current one. Deletes all session rows on success; signed tokens already issued may still validate on other instances until expiry (see the revocation tradeoff at the top of the file). */
export function updatePassword(userId: number, currentPassword: string, newPassword: string): boolean {
  const db = getDb();
  const row = db.prepare('SELECT password_hash, has_local_password FROM users WHERE id = ?')
    .get(userId) as { password_hash: string; has_local_password: number } | undefined;
  if (!row || row.has_local_password === 0) return false;
  if (!verifyPassword(currentPassword, row.password_hash)) return false;
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), userId);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  return true;
}

/** The single account's email, or null before first-run setup. */
export function accountEmail(): string | null {
  const row = getDb().prepare('SELECT email FROM users LIMIT 1').get() as { email: string } | undefined;
  return row?.email ?? null;
}

/**
 * Reset the password for the single existing user and invalidate all
 * sessions. Also restores has_local_password = 1 so the server-logged reset
 * code remains a reliable emergency recovery hatch for OIDC-only installs.
 * Returns the user, or null if no user exists.
 */
export function resetUserPassword(newPassword: string): SessionUser | null {
  const db = getDb();
  const row = db.prepare('SELECT id, email FROM users LIMIT 1').get() as { id: number; email: string } | undefined;
  if (!row) return null;
  db.prepare('UPDATE users SET password_hash = ?, has_local_password = 1 WHERE id = ?')
    .run(hashPassword(newPassword), row.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.id);
  return {
    userId: row.id,
    email: row.email,
    authSource: 'password',
    hasLocalPassword: true,
    reauthenticatedAtMs: null,
  };
}
