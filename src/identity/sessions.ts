/**
 * Browser sessions.
 *
 * The cookie holds 32 random bytes; the database holds sha256 of them. A
 * database leak therefore does not hand anyone a live session. Absolute 12h
 * expiry by default, no sliding renewal — last_seen_at is for the audit trail,
 * not for extending the session.
 */
import { deleteCookie, getCookie, setCookie } from 'h3'
import type { H3Event } from 'h3'
import { clientIp, isHttps, userAgent } from '../http.js'
import type { AuthRuntime } from '../runtime.js'
import type { AuthUser, SessionRecord } from '../store/index.js'
import { SESSION_PREFIX, hashToken, mintSecret, safeEqual } from '../tokens.js'
import { signCsrf } from './crypto.js'

export interface ActiveSession {
  session: SessionRecord
  user: AuthUser
  /** The raw cookie value, so CSRF tokens can be bound to it. */
  raw: string
}

export async function createUserSession(rt: AuthRuntime, event: H3Event, user: AuthUser): Promise<ActiveSession> {
  const cfg = rt.config
  const raw = mintSecret(SESSION_PREFIX)
  const expiresAt = new Date(Date.now() + cfg.lifetimes.sessionMs)
  const session = await rt.store.createSession({
    userId: user.id,
    tokenHash: hashToken(raw),
    expiresAt,
    ip: clientIp(event),
    userAgent: userAgent(event),
  })
  setCookie(event, cfg.cookies.session, raw, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    secure: isHttps(event, cfg.issuer),
    expires: expiresAt,
  })
  return { session, user, raw }
}

/** Nullable read. Expired, revoked or orphaned cookies read as "no session". */
export async function readSession(rt: AuthRuntime, event: H3Event): Promise<ActiveSession | null> {
  const raw = getCookie(event, rt.config.cookies.session)
  if (!raw) return null
  return readSessionByToken(rt, raw)
}

/**
 * Same check from a raw cookie value. For places that hold headers but no
 * H3Event, such as a WebSocket upgrade hook.
 */
export async function readSessionByToken(rt: AuthRuntime, raw: string): Promise<ActiveSession | null> {
  if (!raw) return null

  const store = rt.store
  const session = await store.getSessionByTokenHash(hashToken(raw))
  if (!session) return null
  if (session.revokedAt) return null
  if (session.expiresAt.getTime() <= Date.now()) return null

  const user = await store.getUserById(session.userId)
  if (!user || user.disabled) return null

  // Cheap enough at one user; keeps the audit trail honest.
  if (!session.lastSeenAt || Date.now() - session.lastSeenAt.getTime() > 60_000) {
    await store.touchSession(session.id)
  }
  return { session, user, raw }
}

export async function destroySession(rt: AuthRuntime, event: H3Event): Promise<string | null> {
  const raw = getCookie(event, rt.config.cookies.session)
  deleteCookie(event, rt.config.cookies.session, { path: '/' })
  if (!raw) return null
  return rt.store.revokeSessionByTokenHash(hashToken(raw))
}

/** CSRF token for a form rendered inside a session. */
export function sessionCsrf(rt: AuthRuntime, raw: string): string {
  return signCsrf(`session:${hashToken(raw)}`, rt.config.sessionSecret)
}

export function checkSessionCsrf(rt: AuthRuntime, raw: string, submitted: string | undefined): boolean {
  if (!submitted) return false
  return safeEqual(sessionCsrf(rt, raw), submitted)
}

// ── pre-session CSRF (the login form has no session yet) ───────────────

/** Double-submit: a random nonce lands in a cookie and in the form. */
export function issueLoginCsrf(rt: AuthRuntime, event: H3Event): string {
  const name = rt.config.cookies.loginCsrf
  const existing = getCookie(event, name)
  if (existing) return existing
  const nonce = mintSecret('', 16)
  setCookie(event, name, nonce, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    secure: isHttps(event, rt.config.issuer),
    maxAge: 30 * 60,
  })
  return nonce
}

export function checkLoginCsrf(rt: AuthRuntime, event: H3Event, submitted: string | undefined): boolean {
  const cookie = getCookie(event, rt.config.cookies.loginCsrf)
  if (!cookie || !submitted) return false
  return safeEqual(cookie, submitted)
}
