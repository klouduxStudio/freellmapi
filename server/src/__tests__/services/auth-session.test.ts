import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { initDb, getDb } from '../../db/index.js';
import {
  clearSessionDenylistForTests,
  createSession,
  createUser,
  deleteSession,
  desktopSessionToken,
  hashSessionToken,
  stampSessionReauthenticated,
  validateSession,
} from '../../services/auth.js';

// Dashboard sessions must survive landing on a fresh container instance
// (ephemeral per-instance SQLite on hosts like Vercel): the declarative
// config reseeds the admin account on boot, but the sessions table starts
// empty. Signed v1 tokens validate from the signature + the reseeded user
// row alone; wiping the sessions table below simulates the fresh instance.
describe('stateless dashboard sessions', () => {
  let userId: number;

  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
    initDb(':memory:');
  });

  beforeEach(() => {
    clearSessionDenylistForTests();
    getDb().prepare('DELETE FROM sessions').run();
    getDb().prepare('DELETE FROM users').run();
    userId = createUser('admin@example.com', 'password123').userId;
  });

  it('mints a signed v1 token that validates normally', () => {
    const token = createSession(userId);
    expect(token.startsWith('v1.')).toBe(true);
    expect(token.split('.')).toHaveLength(3);
    expect(validateSession(token)).toMatchObject({
      userId,
      email: 'admin@example.com',
      authSource: 'password',
      hasLocalPassword: true,
      reauthenticatedAtMs: null,
    });
  });

  it('still validates after the sessions table is wiped (fresh instance)', () => {
    const token = createSession(userId);
    getDb().prepare('DELETE FROM sessions').run();
    expect(validateSession(token)).toMatchObject({ userId, email: 'admin@example.com' });
  });

  it('rejects a tampered payload', () => {
    const token = createSession(userId);
    const [version, payload, signature] = token.split('.');
    const forgedPayload = Buffer.from(JSON.stringify({
      sub: userId,
      email: 'attacker@example.com',
      src: 'password',
      iat: Date.now(),
      exp: Date.now() + 60_000,
      jti: 'forged',
    })).toString('base64url');
    expect(forgedPayload).not.toBe(payload);
    expect(validateSession(`${version}.${forgedPayload}.${signature}`)).toBeNull();
  });

  it('rejects a tampered signature', () => {
    const token = createSession(userId);
    const [version, payload, signature] = token.split('.');
    const flipped = (signature[0] === 'A' ? 'B' : 'A') + signature.slice(1);
    expect(validateSession(`${version}.${payload}.${flipped}`)).toBeNull();
    expect(validateSession(`${version}.${payload}.`)).toBeNull();
    expect(validateSession('v1.not-a-token')).toBeNull();
  });

  it('rejects an expired token', () => {
    const token = createSession(userId);
    vi.useFakeTimers();
    try {
      // Past the 30-day session TTL.
      vi.setSystemTime(Date.now() + 31 * 24 * 60 * 60 * 1000);
      expect(validateSession(token)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('rejects a token whose account no longer matches id + email', () => {
    const token = createSession(userId);
    getDb().prepare('UPDATE users SET email = ? WHERE id = ?').run('moved@example.com', userId);
    expect(validateSession(token)).toBeNull();
  });

  it('still validates legacy opaque tokens via the DB lookup', () => {
    const legacyToken = 'legacy-opaque-token-value';
    getDb().prepare('INSERT INTO sessions (token_hash, user_id, expires_at_ms, auth_source) VALUES (?, ?, ?, ?)')
      .run(hashSessionToken(legacyToken), userId, Date.now() + 60_000, 'password');
    expect(validateSession(legacyToken)).toMatchObject({ userId, email: 'admin@example.com' });
    expect(validateSession('unknown-opaque-token')).toBeNull();
  });

  it('logout denylists the token on this instance', () => {
    const token = createSession(userId);
    expect(validateSession(token)).not.toBeNull();
    deleteSession(token);
    expect(validateSession(token)).toBeNull();
    // Even if the DB row reappears, the denylist still rejects it here.
    getDb().prepare('INSERT INTO sessions (token_hash, user_id, expires_at_ms, auth_source) VALUES (?, ?, ?, ?)')
      .run(hashSessionToken(token), userId, Date.now() + 60_000, 'password');
    expect(validateSession(token)).toBeNull();
  });

  it('allows multiple concurrent sessions for the same user', () => {
    const first = createSession(userId);
    const second = createSession(userId);
    const third = createSession(userId, 'oidc');
    expect(new Set([first, second, third]).size).toBe(3);
    // No single-active-session restriction, even across a fresh instance.
    getDb().prepare('DELETE FROM sessions').run();
    expect(validateSession(first)).toMatchObject({ userId, authSource: 'password' });
    expect(validateSession(second)).toMatchObject({ userId, authSource: 'password' });
    expect(validateSession(third)).toMatchObject({ userId, authSource: 'oidc' });
  });

  it('merges OIDC reauth state from the DB row when present', () => {
    const token = createSession(userId, 'oidc');
    const now = Date.now();
    expect(stampSessionReauthenticated(hashSessionToken(token), now)).toBe(true);
    expect(validateSession(token)).toMatchObject({ authSource: 'oidc', reauthenticatedAtMs: now });
    // On a fresh instance the stamp is gone, but the session itself survives.
    getDb().prepare('DELETE FROM sessions').run();
    expect(validateSession(token)).toMatchObject({ authSource: 'oidc', reauthenticatedAtMs: null });
  });

  it('desktop session tokens keep working', () => {
    const token = desktopSessionToken();
    expect(validateSession(token)).toMatchObject({ authSource: 'desktop' });
    getDb().prepare('DELETE FROM sessions').run();
    expect(validateSession(token)).toMatchObject({ authSource: 'desktop' });
  });
});
