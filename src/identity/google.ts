/**
 * "Continue with Google".
 *
 * This server stays the authorization server for ChatGPT and friends. Google
 * only replaces the "prove you are you" step, so this file is the app acting
 * as an OpenID Connect *client* — authorization code + PKCE + nonce, exactly
 * the flow it demands of its own clients.
 *
 * Trust rules, in order, because the order is the security:
 *
 *   1. `state` must match the sealed flow cookie, or the callback is somebody
 *      else's login being pushed into this browser.
 *   2. The id_token signature is checked against Google's JWKS *before* any
 *      claim in it is read. An unverified JWT is attacker-controlled JSON.
 *   3. iss / aud / exp / nonce, then email_verified, then the allowlist.
 *
 * The flow cookie carries state, the PKCE verifier and the nonce, sealed with
 * AES-256-GCM off the session secret. No server-side table: a tampered cookie
 * fails to open and reads as "no flow in progress".
 *
 * Everything here is pure or a plain fetch — no h3, no store — so the parts
 * that are easy to get silently wrong are unit-testable.
 */
import { createHash, createPublicKey, createVerify } from 'node:crypto'
import type { GoogleConfig } from '../config.js'
import { mintSecret, safeEqual } from '../tokens.js'
import { openJson, sealJson } from './crypto.js'

/** Default name of the sealed flow cookie; `config.cookies.googleFlow` wins. */
export const GOOGLE_FLOW_COOKIE = 'c4_google_flow'
/** The user has ten minutes to finish at Google. */
export const FLOW_TTL_MS = 10 * 60 * 1000
/** Clock skew allowed on the id_token's exp / iat. */
export const CLOCK_SKEW_MS = 60 * 1000
export const GOOGLE_SCOPE = 'openid email profile'
/** Start-route budget per IP. */
export const START_RATE_LIMIT = { max: 30, windowMs: 60 * 60 * 1000 }

const DISCOVERY_TTL_MS = 60 * 60 * 1000

// ── endpoints ─────────────────────────────────────────────────────────

export interface GoogleEndpoints {
  authorize: string
  token: string
  discovery: string
  /** Values `iss` may take. Google's own documents disagree with themselves, hence two. */
  issuers: string[]
}

/**
 * The real Google, unless `issuerBase` is set — the smoke test points it at a
 * local fake and gets the same shape of endpoints back.
 */
export function googleEndpoints(cfg: GoogleConfig): GoogleEndpoints {
  const base = (cfg.issuerBase || '').replace(/\/+$/, '')
  if (base) {
    return {
      authorize: `${base}/o/oauth2/v2/auth`,
      token: `${base}/token`,
      discovery: `${base}/.well-known/openid-configuration`,
      issuers: [base],
    }
  }
  return {
    authorize: 'https://accounts.google.com/o/oauth2/v2/auth',
    token: 'https://oauth2.googleapis.com/token',
    discovery: 'https://accounts.google.com/.well-known/openid-configuration',
    issuers: ['https://accounts.google.com', 'accounts.google.com'],
  }
}

export function googleRedirectUri(issuer: string): string {
  return `${issuer.replace(/\/+$/, '')}/oauth/login/google/callback`
}

// ── the flow cookie ───────────────────────────────────────────────────

export interface FlowState {
  state: string
  verifier: string
  nonce: string
  returnTo: string | null
  /** Minted at, epoch ms. The cookie's own Max-Age is a hint; this is the rule. */
  at: number
}

export function newFlowState(returnTo: string | null): FlowState {
  return {
    state: mintSecret('', 16),
    verifier: mintSecret('', 32),
    nonce: mintSecret('', 16),
    returnTo,
    at: Date.now(),
  }
}

export function sealFlow(flow: FlowState, masterSecret: string): string {
  return sealJson(flow, masterSecret, 'google-flow')
}

/** Null for missing, tampered, malformed or expired. The caller cannot tell which, and does not need to. */
export function openFlow(blob: unknown, masterSecret: string, now = Date.now()): FlowState | null {
  const flow = openJson<FlowState>(blob, masterSecret, 'google-flow')
  if (!flow || typeof flow !== 'object') return null
  if (typeof flow.state !== 'string' || !flow.state) return null
  if (typeof flow.verifier !== 'string' || !flow.verifier) return null
  if (typeof flow.nonce !== 'string' || !flow.nonce) return null
  if (typeof flow.at !== 'number' || !Number.isFinite(flow.at)) return null
  if (now - flow.at > FLOW_TTL_MS || flow.at - now > CLOCK_SKEW_MS) return null
  return { ...flow, returnTo: typeof flow.returnTo === 'string' ? flow.returnTo : null }
}

/** RFC 7636 S256 challenge for a verifier. */
export function pkceChallenge(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url')
}

export function authorizeUrl(cfg: GoogleConfig, issuer: string, flow: FlowState): string {
  const url = new URL(googleEndpoints(cfg).authorize)
  const params: Record<string, string> = {
    client_id: cfg.clientId,
    redirect_uri: googleRedirectUri(issuer),
    response_type: 'code',
    scope: GOOGLE_SCOPE,
    state: flow.state,
    nonce: flow.nonce,
    code_challenge: pkceChallenge(flow.verifier),
    code_challenge_method: 'S256',
    access_type: 'online',
    prompt: 'select_account',
  }
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v)
  return url.toString()
}

// ── the allowlist ─────────────────────────────────────────────────────

/** Case-insensitive, whitespace-trimmed, exact address match. No domain wildcards on purpose. */
export function emailAllowed(email: unknown, allowed: string[]): boolean {
  const want = String(email ?? '').trim().toLowerCase()
  if (!want) return false
  return allowed.some(a => a.trim().toLowerCase() === want)
}

/**
 * Which local account a brand-new Google identity attaches to.
 *
 * This server has one human. If the database agrees — exactly one non-disabled
 * user — the allowlisted address is that person and the link is made. Any
 * other count and we refuse rather than guess; an existing link is then the
 * only way in.
 */
export function linkTarget<T extends { disabled: boolean }>(users: T[]): T | null {
  const active = users.filter(u => !u.disabled)
  return active.length === 1 ? active[0] : null
}

// ── id_token verification ─────────────────────────────────────────────

export interface Jwks { keys: any[] }

export interface GoogleClaims {
  sub: string
  email: string
  emailVerified: true
  name: string | null
  picture: string | null
}

export type VerifyResult =
  | { ok: true, claims: GoogleClaims }
  | { ok: false, reason: string }

export interface VerifyOptions {
  jwks: Jwks
  clientId: string
  issuers: string[]
  nonce: string
  now?: number
}

function decodeSegment(seg: string): any {
  return JSON.parse(Buffer.from(seg, 'base64url').toString('utf8'))
}

function selectKey(jwks: Jwks, kid: unknown): any | null {
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : []
  const usable = keys.filter(k => k && k.kty === 'RSA' && k.n && k.e && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig'))
  if (kid) return usable.find(k => k.kid === kid) ?? null
  return usable.length === 1 ? usable[0] : null
}

/**
 * Verify a Google id_token end to end. Signature first, claims second; a
 * failure is a reason string for the audit log and nothing else — the page
 * the user sees never distinguishes them.
 */
export function verifyIdToken(idToken: unknown, opts: VerifyOptions): VerifyResult {
  const parts = String(idToken ?? '').split('.')
  if (parts.length !== 3) return { ok: false, reason: 'malformed' }

  let header: any
  let payload: any
  try {
    header = decodeSegment(parts[0])
    payload = decodeSegment(parts[1])
  }
  catch {
    return { ok: false, reason: 'undecodable' }
  }
  // Pinned, not negotiated: 'none' and any HMAC alg would let the token sign itself.
  if (header?.alg !== 'RS256') return { ok: false, reason: 'bad_alg' }

  const jwk = selectKey(opts.jwks, header.kid)
  if (!jwk) return { ok: false, reason: 'unknown_kid' }

  let publicKey
  try {
    publicKey = createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' })
  }
  catch {
    return { ok: false, reason: 'bad_jwk' }
  }

  const verifier = createVerify('RSA-SHA256')
  verifier.update(`${parts[0]}.${parts[1]}`)
  verifier.end()
  let signatureOk = false
  try {
    signatureOk = verifier.verify(publicKey, Buffer.from(parts[2], 'base64url'))
  }
  catch {
    signatureOk = false
  }
  if (!signatureOk) return { ok: false, reason: 'bad_signature' }

  // Only now is anything in the payload worth reading.
  if (!opts.issuers.includes(String(payload?.iss ?? ''))) return { ok: false, reason: 'bad_iss' }

  const aud = Array.isArray(payload.aud) ? payload.aud.map(String) : [String(payload.aud ?? '')]
  if (!aud.includes(opts.clientId)) return { ok: false, reason: 'bad_aud' }
  if (aud.length > 1 && String(payload.azp ?? '') !== opts.clientId) return { ok: false, reason: 'bad_azp' }

  const now = opts.now ?? Date.now()
  if (typeof payload.exp !== 'number') return { ok: false, reason: 'no_exp' }
  if (payload.exp * 1000 + CLOCK_SKEW_MS <= now) return { ok: false, reason: 'expired' }
  if (typeof payload.iat === 'number' && payload.iat * 1000 - CLOCK_SKEW_MS > now) return { ok: false, reason: 'issued_in_future' }

  const nonce = String(payload.nonce ?? '')
  if (!nonce || !safeEqual(nonce, opts.nonce)) return { ok: false, reason: 'bad_nonce' }

  const sub = String(payload.sub ?? '')
  if (!sub) return { ok: false, reason: 'no_sub' }

  const email = String(payload.email ?? '').trim().toLowerCase()
  if (!email) return { ok: false, reason: 'no_email' }
  // Google sends a boolean; some OIDC providers send the string. Nothing else counts.
  if (payload.email_verified !== true && payload.email_verified !== 'true') {
    return { ok: false, reason: 'email_unverified' }
  }

  return {
    ok: true,
    claims: {
      sub,
      email,
      emailVerified: true,
      name: payload.name ? String(payload.name) : null,
      picture: payload.picture ? String(payload.picture) : null,
    },
  }
}

// ── network ───────────────────────────────────────────────────────────

export interface DiscoveryDocument {
  issuer?: string
  jwks_uri?: string
  authorization_endpoint?: string
  token_endpoint?: string
}

const cache = new Map<string, { at: number, value: any }>()

async function cached<T>(key: string, ttlMs: number, load: () => Promise<T>): Promise<T> {
  const hit = cache.get(key)
  if (hit && Date.now() - hit.at < ttlMs) return hit.value as T
  const value = await load()
  cache.set(key, { at: Date.now(), value })
  return value
}

/** Tests and the smoke run drop the memoised discovery / JWKS documents. */
export function resetGoogleCache(): void {
  cache.clear()
}

async function getJson(url: string, label: string): Promise<any> {
  const res = await fetch(url, { headers: { accept: 'application/json' } })
  if (!res.ok) throw new Error(`${label} ${res.status}`)
  return res.json()
}

export async function fetchDiscovery(endpoints: GoogleEndpoints): Promise<DiscoveryDocument> {
  return cached(`discovery:${endpoints.discovery}`, DISCOVERY_TTL_MS, () => getJson(endpoints.discovery, 'google discovery'))
}

export async function fetchJwks(jwksUri: string): Promise<Jwks> {
  return cached(`jwks:${jwksUri}`, DISCOVERY_TTL_MS, () => getJson(jwksUri, 'google jwks'))
}

export interface TokenResponse {
  id_token?: string
  access_token?: string
  token_type?: string
  expires_in?: number
}

/**
 * Trade the code for tokens. The client secret goes in the body, over TLS, and
 * nothing from the response is ever logged — the id_token is a bearer identity
 * assertion and the access token is a Google credential.
 */
export async function exchangeCode(cfg: GoogleConfig, issuer: string, code: string, verifier: string): Promise<TokenResponse> {
  const endpoints = googleEndpoints(cfg)
  const res = await fetch(endpoints.token, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'accept': 'application/json' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      redirect_uri: googleRedirectUri(issuer),
      code_verifier: verifier,
    }).toString(),
  })
  if (!res.ok) {
    // Google's error body names the failure mode (invalid_grant, redirect_uri_mismatch)
    // and carries no secret, but it is still not echoed to the browser.
    const text = await res.text().catch(() => '')
    let short = ''
    try {
      short = String(JSON.parse(text)?.error ?? '')
    }
    catch {
      short = ''
    }
    throw new Error(`google token ${res.status}${short ? ` ${short}` : ''}`)
  }
  return res.json() as Promise<TokenResponse>
}

// ── the login page button ─────────────────────────────────────────────

/**
 * What the login and authorize pages pass to `loginPage({ providers })`.
 * Empty when Google is not configured, which is what keeps the button off the
 * page in the same breath as the routes being 404.
 */
export function googleProviders(cfg: GoogleConfig, returnTo?: string | null): Array<{ id: string, name: string, href: string }> {
  if (!cfg.configured) return []
  const href = returnTo
    ? `/oauth/login/google?return_to=${encodeURIComponent(returnTo)}`
    : '/oauth/login/google'
  return [{ id: 'google', name: 'Google', href }]
}
