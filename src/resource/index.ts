/**
 * Resource-server seam. Anything that wants to be protected by an access
 * token issued here calls requireBearer(); anything protected by a browser
 * login calls requireSession().
 *
 * The 401 here is load-bearing for MCP clients: RFC 9728 says an unauthorized
 * response points at the protected-resource metadata, and that pointer is how
 * ChatGPT and Claude discover where to send the user to log in. Get the header
 * wrong and the client just reports "connection failed".
 */
import { createError, getMethod, getRequestHeader, getRequestURL, setResponseHeader } from 'h3'
import type { H3Event } from 'h3'
import { clientIp, noStore } from '../http.js'
import { readSession } from '../identity/sessions.js'
import type { ActiveSession } from '../identity/sessions.js'
import type { AuthRuntime } from '../runtime.js'
import { hashToken } from '../tokens.js'

export interface AuthContext {
  userId: string
  clientId: string
  scopes: string[]
  tokenId: string
}

export interface RequireBearerOptions {
  /** Every listed scope must be present on the token. */
  scopes?: string[]
}

function metadataUrl(issuer: string): string {
  return `${issuer}/.well-known/oauth-protected-resource`
}

function challenge(issuer: string, error: string, description: string, scope?: string): string {
  const parts = [
    `Bearer resource_metadata="${metadataUrl(issuer)}"`,
    `error="${error}"`,
    `error_description="${description.replace(/"/g, '')}"`,
  ]
  if (scope) parts.push(`scope="${scope}"`)
  return parts.join(', ')
}

/** Only touch last_used_at once a minute; this runs on every call. */
const TOUCH_INTERVAL_MS = 60_000

export async function requireBearer(rt: AuthRuntime, event: H3Event, opts: RequireBearerOptions = {}): Promise<AuthContext> {
  const cfg = rt.config
  noStore(event)

  const reject = async (status: number, error: string, description: string, scope?: string, detail?: Record<string, any>): Promise<never> => {
    setResponseHeader(event, 'WWW-Authenticate', challenge(cfg.issuer, error, description, scope))
    await rt.store.logEvent({
      kind: 'bearer_rejected',
      ip: clientIp(event),
      detail: { error, reason: description, ...(detail ?? {}) },
    })
    throw createError({ statusCode: status, statusMessage: description, data: { error, error_description: description } })
  }

  const header = getRequestHeader(event, 'authorization') || ''
  const match = /^Bearer\s+(.+)$/i.exec(header.trim())
  if (!match) {
    // No credentials at all: RFC 6750 says the challenge carries no error code.
    setResponseHeader(event, 'WWW-Authenticate', `Bearer resource_metadata="${metadataUrl(cfg.issuer)}"`)
    // Logged so a client that never gets past discovery still leaves a trace.
    await rt.store.logEvent({
      kind: 'bearer_missing',
      ip: clientIp(event),
      detail: { method: getMethod(event), path: getRequestURL(event).pathname, ua: (getRequestHeader(event, 'user-agent') || '').slice(0, 200) },
    })
    throw createError({ statusCode: 401, statusMessage: 'authorization required', data: { error: 'invalid_token' } })
  }

  const store = rt.store
  const token = await store.getTokenByHash(hashToken(match[1].trim()))
  if (!token) return reject(401, 'invalid_token', 'token not found')
  if (token.kind !== 'access') return reject(401, 'invalid_token', 'not an access token', undefined, { tokenId: token.id })
  if (token.revokedAt) return reject(401, 'invalid_token', 'token revoked', undefined, { tokenId: token.id })
  if (token.expiresAt.getTime() <= Date.now()) return reject(401, 'invalid_token', 'token expired', undefined, { tokenId: token.id })
  // Audience binding (RFC 8707): a token minted for something else is not ours.
  if ((token.resource ?? cfg.resource) !== cfg.resource) {
    return reject(401, 'invalid_token', 'token was not issued for this resource', undefined, { tokenId: token.id })
  }

  const required = opts.scopes ?? []
  const missing = required.filter(s => !token.scopes.includes(s))
  if (missing.length) {
    return reject(403, 'insufficient_scope', `missing scope: ${missing.join(' ')}`, required.join(' '), { tokenId: token.id })
  }

  if (!token.lastUsedAt || Date.now() - token.lastUsedAt.getTime() > TOUCH_INTERVAL_MS) {
    await store.touchToken(token.id)
  }

  return { userId: token.userId, clientId: token.clientId, scopes: token.scopes, tokenId: token.id }
}

/** Nullable session read. Never throws for "not logged in". */
export async function getSession(rt: AuthRuntime, event: H3Event): Promise<ActiveSession | null> {
  return readSession(rt, event)
}

/**
 * Session or bust. API paths get a 401 JSON body; anything else is a browser
 * and gets bounced to the login page with a return_to.
 */
export async function requireSession(rt: AuthRuntime, event: H3Event): Promise<ActiveSession> {
  const session = await readSession(rt, event)
  if (session) return session

  const url = getRequestURL(event)
  if (url.pathname.startsWith('/api/')) {
    noStore(event)
    throw createError({ statusCode: 401, statusMessage: 'Unauthorized' })
  }
  // setResponseHeader writes straight to the node response, so the Location
  // survives h3's error handler and the browser follows the 302.
  const returnTo = url.pathname + url.search
  noStore(event)
  setResponseHeader(event, 'Location', `/oauth/login?return_to=${encodeURIComponent(returnTo)}`)
  throw createError({ statusCode: 302, statusMessage: 'Found' })
}

export type { ActiveSession }
