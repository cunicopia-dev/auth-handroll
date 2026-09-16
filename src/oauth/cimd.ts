/**
 * Client ID Metadata Documents.
 *
 * A CIMD client identifies itself with an https URL that serves its own
 * registration document — no registration call, no shared secret. ChatGPT
 * uses https://chatgpt.com/oauth/client.json (and per-connector
 * https://chatgpt.com/oauth/{id}/client.json).
 *
 * Trust comes from two places and nowhere else: the URL's host must be on our
 * redirect-origin allowlist, and the document must claim exactly the URL we
 * fetched it from. Everything past that is shape checking.
 *
 * validateClientMetadata() is pure and is what the tests exercise; the fetch
 * wrapper adds a timeout, a size cap and a content-type check.
 */
import { allowedClientHosts, redirectUriAllowed } from './redirects.js'

export const CIMD_TIMEOUT_MS = 5000
export const CIMD_MAX_BYTES = 64 * 1024
/** Re-fetch a cached document once it is this old. */
export const CIMD_TTL_MS = 60 * 60 * 1000

export interface ClientMetadata {
  clientId: string
  name: string
  redirectUris: string[]
  tokenEndpointAuthMethod: string
  raw: Record<string, any>
}

export type CimdResult =
  | { ok: true, metadata: ClientMetadata }
  | { ok: false, error: string }

/** Is this client_id a CIMD URL at all (vs. a dcr_/static opaque id)? */
export function looksLikeCimd(clientId: string): boolean {
  return /^https?:\/\//i.test(clientId)
}

/** The client_id URL itself must be https and on an allowlisted host. */
export function cimdUrlAcceptable(clientId: string, origins: string[]): boolean {
  let u: URL
  try {
    u = new URL(clientId)
  }
  catch {
    return false
  }
  if (u.protocol !== 'https:') return false
  if (u.hash) return false
  return allowedClientHosts(origins).has(u.hostname.toLowerCase())
}

/**
 * Validate a fetched client metadata document against the URL it came from.
 *
 * `origins` is the redirect allowlist: a CIMD client does not get to name
 * redirect targets we would refuse from a DCR client.
 */
export function validateClientMetadata(url: string, doc: unknown, origins: string[]): CimdResult {
  if (!cimdUrlAcceptable(url, origins)) {
    return { ok: false, error: 'client_id is not an https URL on an allowed host' }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, error: 'client metadata document is not a JSON object' }
  }
  const d = doc as Record<string, any>

  if (d.client_id !== url) {
    return { ok: false, error: 'client metadata client_id does not match the document URL' }
  }

  const uris = d.redirect_uris
  if (!Array.isArray(uris) || uris.length === 0) {
    return { ok: false, error: 'client metadata has no redirect_uris' }
  }
  const redirectUris: string[] = []
  for (const uri of uris) {
    if (typeof uri !== 'string' || !redirectUriAllowed(uri, origins)) {
      return { ok: false, error: `redirect_uri not allowed: ${typeof uri === 'string' ? uri : '(non-string)'}` }
    }
    if (!redirectUris.includes(uri)) redirectUris.push(uri)
  }

  // Three spellings in the wild. ChatGPT's real document, for instance, sets
  // the singular to "private_key_jwt" and lists ["none","private_key_jwt"] in
  // the plural — it prefers JWT auth but will do a public-client flow. Since
  // our metadata advertises "none" and nothing else, what matters is whether
  // "none" appears anywhere; a client that declares only a method we cannot
  // honour is the one to refuse.
  const declared = new Set<string>()
  if (typeof d.token_endpoint_auth_method === 'string') declared.add(d.token_endpoint_auth_method)
  for (const key of ['token_endpoint_auth_methods_supported', 'token_endpoint_auth_methods']) {
    if (Array.isArray(d[key])) {
      for (const m of d[key]) if (typeof m === 'string') declared.add(m)
    }
  }
  if (declared.size && !declared.has('none')) {
    return { ok: false, error: `client does not support token_endpoint_auth_method "none" (declares ${[...declared].join(', ')})` }
  }

  const name = typeof d.client_name === 'string' && d.client_name.trim()
    ? d.client_name.trim().slice(0, 200)
    : new URL(url).hostname

  return {
    ok: true,
    metadata: {
      clientId: url,
      name,
      redirectUris,
      tokenEndpointAuthMethod: 'none',
      raw: d,
    },
  }
}

/** Fetch a CIMD with a timeout, a 64KB cap and a JSON content-type check. */
export async function fetchClientMetadata(url: string): Promise<{ ok: true, doc: any } | { ok: false, error: string }> {
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), CIMD_TIMEOUT_MS)
  try {
    const res = await fetch(url, {
      signal: ac.signal,
      redirect: 'error',
      headers: { accept: 'application/json' },
    })
    if (!res.ok) return { ok: false, error: `client metadata fetch failed: HTTP ${res.status}` }

    const ctype = (res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase()
    if (ctype !== 'application/json') {
      return { ok: false, error: `client metadata must be application/json, got ${ctype || '(none)'}` }
    }

    const buf = await res.arrayBuffer()
    if (buf.byteLength > CIMD_MAX_BYTES) {
      return { ok: false, error: 'client metadata document is too large' }
    }
    try {
      return { ok: true, doc: JSON.parse(Buffer.from(buf).toString('utf8')) }
    }
    catch {
      return { ok: false, error: 'client metadata document is not valid JSON' }
    }
  }
  catch (err: any) {
    return { ok: false, error: `client metadata fetch failed: ${err?.name === 'AbortError' ? 'timeout' : String(err?.message || err)}` }
  }
  finally {
    clearTimeout(timer)
  }
}
