/**
 * Client authentication at the token and revocation endpoints.
 *
 * handroll started public-only, and public is still the default: PKCE is the
 * credential and no secret exists to leak. A confidential client is the other
 * shape — a server-side relying party that can keep a secret and would rather
 * prove it holds one. Both are supported, and which one a client is comes from
 * the registration, not from what it sends: a client registered as public that
 * turns up with a secret is refused, because the only thing that can produce
 * that request is a confusion worth stopping.
 *
 * Only the sha256 of a secret is ever stored, and the comparison is
 * timing-safe. The plaintext exists in exactly one HTTP response, the 201 from
 * dynamic registration.
 *
 * Pure — no store, no h3. Imported by tests directly.
 */
import { hashToken, mintSecret, safeEqual } from '../tokens.js'

export const AUTH_METHOD_NONE = 'none'
export const AUTH_METHOD_BASIC = 'client_secret_basic'
export const AUTH_METHOD_POST = 'client_secret_post'

/** Everything a client may register as. */
export const CLIENT_AUTH_METHODS = [AUTH_METHOD_NONE, AUTH_METHOD_BASIC, AUTH_METHOD_POST]

/** The two that mean "this client holds a secret". */
export const CONFIDENTIAL_METHODS = [AUTH_METHOD_BASIC, AUTH_METHOD_POST]

export function isConfidentialMethod(method: string): boolean {
  return CONFIDENTIAL_METHODS.includes(method)
}

/** 32 bytes of CSPRNG, prefixed so a leak greps out of a log. */
export function mintClientSecret(): string {
  return mintSecret('c4cs_', 32)
}

export function hashClientSecret(secret: string): string {
  return hashToken(secret)
}

/**
 * RFC 6749 §2.3.1 says the client id and secret in a Basic header are
 * form-urlencoded before being base64'd. Almost nobody encodes, but a secret
 * containing a `+` from a library that does would otherwise silently mismatch,
 * so decode and accept either spelling.
 */
export function parseBasicAuth(header: string | null | undefined): { clientId: string, clientSecret: string } | null {
  const m = /^Basic\s+([A-Za-z0-9+/=_-]+)\s*$/i.exec(String(header ?? '').trim())
  if (!m) return null
  let decoded: string
  try {
    decoded = Buffer.from(m[1], 'base64').toString('utf8')
  }
  catch {
    return null
  }
  const idx = decoded.indexOf(':')
  if (idx < 0) return null
  const decode = (v: string) => {
    try {
      return decodeURIComponent(v.replace(/\+/g, ' '))
    }
    catch {
      return v
    }
  }
  return { clientId: decode(decoded.slice(0, idx)), clientSecret: decode(decoded.slice(idx + 1)) }
}

export interface ClientAuthAttempt {
  /** From the Basic header when there is one, else the body. */
  clientId: string
  secret: string | null
  via: 'basic' | 'post' | 'none'
  /** The Basic header and the body disagreed about who is calling. */
  conflict: boolean
}

/** What the request actually presented, before anything is judged. */
export function readClientAuth(
  authorization: string | null | undefined,
  body: Record<string, string>,
): ClientAuthAttempt {
  const basic = parseBasicAuth(authorization)
  const bodyId = String(body.client_id ?? '').trim()
  const bodySecret = String(body.client_secret ?? '')

  if (basic) {
    return {
      clientId: basic.clientId,
      secret: basic.clientSecret,
      via: 'basic',
      conflict: Boolean(bodyId) && bodyId !== basic.clientId,
    }
  }
  if (bodySecret) {
    return { clientId: bodyId, secret: bodySecret, via: 'post', conflict: false }
  }
  return { clientId: bodyId, secret: null, via: 'none', conflict: false }
}

export interface AuthenticatableClient {
  tokenEndpointAuthMethod: string
  clientSecretHash: string | null
}

export type ClientAuthResult =
  | { ok: true }
  | { ok: false, status: number, error: string, description: string, challenge: boolean }

const refuse = (description: string, challenge = false): ClientAuthResult =>
  ({ ok: false, status: 401, error: 'invalid_client', description, challenge })

/**
 * Does what the request presented satisfy what the client registered?
 *
 * `challenge` on a failure means the answer carries
 * `WWW-Authenticate: Basic realm="oauth"` — RFC 6749 §5.2 requires it when the
 * client tried to authenticate with the Authorization header, and only then.
 */
export function checkClientAuth(client: AuthenticatableClient, attempt: ClientAuthAttempt): ClientAuthResult {
  if (attempt.conflict) {
    return refuse('client_id in the Authorization header does not match the request body', true)
  }

  const method = client.tokenEndpointAuthMethod || AUTH_METHOD_NONE

  if (!isConfidentialMethod(method)) {
    if (attempt.secret !== null) {
      return refuse('this client is registered as public and must not present a client secret', attempt.via === 'basic')
    }
    return { ok: true }
  }

  if (!client.clientSecretHash) {
    // Registered confidential, no secret on the row. Nothing can ever satisfy
    // this, and pretending otherwise would authenticate everybody.
    return refuse('client has no secret on file; re-register it', attempt.via === 'basic')
  }
  if (attempt.secret === null) {
    return refuse(`client authentication is required (${method})`, method === AUTH_METHOD_BASIC)
  }
  if (attempt.via === 'basic' && method !== AUTH_METHOD_BASIC) {
    return refuse(`this client is registered for ${method}, not client_secret_basic`, true)
  }
  if (attempt.via === 'post' && method !== AUTH_METHOD_POST) {
    return refuse(`this client is registered for ${method}, not client_secret_post`, method === AUTH_METHOD_BASIC)
  }
  if (!safeEqual(hashClientSecret(attempt.secret), client.clientSecretHash)) {
    return refuse('client secret does not match', attempt.via === 'basic')
  }
  return { ok: true }
}
