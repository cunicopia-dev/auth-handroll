/**
 * Small h3 helpers shared by the auth routes. Everything is imported from
 * 'h3' by name — this package never relies on Nitro auto-imports.
 */
import {
  getMethod,
  getRequestHeader,
  getRequestProtocol,
  readBody,
  setResponseHeader,
  setResponseStatus,
} from 'h3'
import type { H3Event } from 'h3'

export function noStore(event: H3Event): void {
  setResponseHeader(event, 'Cache-Control', 'no-store')
  setResponseHeader(event, 'Pragma', 'no-cache')
}

/**
 * CORS for the endpoints a browser-based client calls directly: the metadata
 * documents and the token / register / revoke endpoints. These carry no
 * cookies and authenticate with PKCE + the request body, so `*` is correct
 * here and would not be on a cookie-authenticated route.
 */
export function cors(event: H3Event): void {
  setResponseHeader(event, 'Access-Control-Allow-Origin', '*')
  setResponseHeader(event, 'Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
  setResponseHeader(event, 'Access-Control-Allow-Headers', 'Content-Type, Authorization, MCP-Protocol-Version')
  setResponseHeader(event, 'Access-Control-Max-Age', 600)
}

/** Answer a CORS preflight. Returns true when the request is done. */
export function handledPreflight(event: H3Event): boolean {
  if (getMethod(event) !== 'OPTIONS') return false
  cors(event)
  setResponseStatus(event, 204)
  return true
}

/**
 * Whether X-Forwarded-* on this request may be believed.
 *
 * A forwarded header is a claim by whoever last touched the request. Behind a
 * reverse proxy that sets them, the claim is the truth; on a socket anyone can
 * open, it is a free-form string that decides whether the session cookie gets
 * its Secure flag and which IP the rate limiter counts against.
 *
 * Default is true, because a host app that mounts these handlers inside Nuxt
 * or Nitro has already made that decision at its own ingress. The standalone
 * server (`handroll serve`) sets it explicitly from HANDROLL_TRUST_PROXY, and
 * defaults it to false — it is the thing listening on the socket.
 */
export function trustsProxy(event: H3Event): boolean {
  return event.context?.trustProxy !== false
}

/**
 * True when the request reached us over TLS (directly or via a proxy).
 * Decides the Secure flag on the session cookie, so getting it wrong either
 * leaks the cookie over http or stops it being sent at all.
 *
 * `event.context.publicRequest` is set by the host app's own ingress
 * middleware, if it has one. When it is set, the issuer says what the public
 * host speaks.
 */
export function isHttps(event: H3Event, issuer: string): boolean {
  const trusted = trustsProxy(event)
  if (trusted) {
    const proto = (getRequestHeader(event, 'x-forwarded-proto') || '').split(',')[0].trim().toLowerCase()
    if (proto) return proto === 'https'
  }
  if (event.context.publicRequest === true) {
    try {
      return new URL(String(issuer || '')).protocol === 'https:'
    }
    catch {
      return true
    }
  }
  return getRequestProtocol(event, { xForwardedProto: trusted }) === 'https'
}

/** First X-Forwarded-For entry, else the socket address. */
export function clientIp(event: H3Event): string | null {
  if (trustsProxy(event)) {
    const xff = getRequestHeader(event, 'x-forwarded-for')
    if (xff) {
      const first = xff.split(',')[0].trim()
      if (first) return first
    }
  }
  return event.node?.req?.socket?.remoteAddress ?? null
}

export function userAgent(event: H3Event): string | null {
  return (getRequestHeader(event, 'user-agent') || '').slice(0, 500) || null
}

/**
 * Body of a token-style endpoint: form-encoded per RFC 6749, but every MCP
 * client we have met also tries JSON, so accept both.
 */
export async function readFormOrJson(event: H3Event): Promise<Record<string, string>> {
  const ctype = (getRequestHeader(event, 'content-type') || '').split(';')[0].trim().toLowerCase()
  const out: Record<string, string> = {}
  if (ctype === 'application/json') {
    const body = await readBody(event).catch(() => null)
    if (body && typeof body === 'object') {
      for (const [k, v] of Object.entries(body as Record<string, any>)) {
        if (v === null || v === undefined) continue
        out[k] = Array.isArray(v) ? v.join(' ') : String(v)
      }
    }
    return out
  }
  const raw = await readBody(event).catch(() => null)
  if (typeof raw === 'string') {
    for (const [k, v] of new URLSearchParams(raw)) out[k] = v
    return out
  }
  if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw as Record<string, any>)) {
      if (v === null || v === undefined) continue
      out[k] = Array.isArray(v) ? String(v[0]) : String(v)
    }
  }
  return out
}

/**
 * Where the login form may send the browser afterwards.
 *
 * Only a same-origin path back into an authorize request. Anything absolute,
 * protocol-relative, or pointing somewhere else in the app is dropped rather
 * than rejected — login still succeeds, it just lands on the dashboard.
 */
/**
 * A return_to is only ever a same-origin path: it must start with a single
 * slash, carry no scheme, host, backslash or line break, and never point back
 * at the login or logout routes (loops). Anything else reads as "no return_to"
 * and the caller falls back to its default.
 */
export function safeReturnTo(raw: unknown): string | null {
  const value = String(raw ?? '')
  if (!value.startsWith('/')) return null
  if (value.startsWith('//') || value.startsWith('/\\')) return null
  if (/[\r\n\t\0]/.test(value)) return null
  if (/^\/[^?#]*:/.test(value.split('?')[0])) return null // "/evil.com:443" style
  if (value.length > 2048) return null
  const path = value.split(/[?#]/)[0]
  if (path === '/oauth/login' || path.startsWith('/oauth/login/') || path === '/oauth/logout') return null
  return value
}

export function html(event: H3Event, body: string, status = 200): string {
  setResponseStatus(event, status)
  setResponseHeader(event, 'Content-Type', 'text/html; charset=utf-8')
  setResponseHeader(event, 'X-Frame-Options', 'DENY')
  setResponseHeader(event, 'Referrer-Policy', 'no-referrer')
  noStore(event)
  return body
}
