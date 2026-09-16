/**
 * Secret material: how values are minted, prefixed and hashed.
 *
 * Rule for the whole auth system: the plaintext of a session token, an
 * authorization code, an access token or a refresh token exists in exactly
 * one HTTP response and nowhere else. The database only ever sees sha256.
 *
 * Pure — node:crypto only. Imported by tests directly.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

export const ACCESS_PREFIX = 'c4at_'
export const REFRESH_PREFIX = 'c4rt_'
export const CODE_PREFIX = 'c4ac_'
export const SESSION_PREFIX = 'c4sn_'

/** 32 bytes of CSPRNG as base64url, with a prefix so a leak is greppable. */
export function mintSecret(prefix = '', bytes = 32): string {
  return prefix + randomBytes(bytes).toString('base64url')
}

export function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex')
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8')
  const bb = Buffer.from(b, 'utf8')
  if (ab.length !== bb.length) return false
  return timingSafeEqual(ab, bb)
}

/**
 * Deterministic token-family id for an authorization code.
 *
 * Every token minted from one code shares a family_id, and refresh rotation
 * keeps it, so revoking the family kills the whole lineage. Deriving the id
 * from the code hash means a replayed code can find its descendants without
 * storing the code hash on every token row.
 */
export function familyIdForCode(codeHash: string): string {
  const h = createHash('sha256').update(`family:${codeHash}`).digest()
  // Stamp version 4 / variant 10 so it is a well-formed UUID for the uuid column.
  h[6] = (h[6] & 0x0f) | 0x40
  h[8] = (h[8] & 0x3f) | 0x80
  const hex = h.subarray(0, 16).toString('hex')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}

/** RFC 7636 S256: BASE64URL(SHA256(ASCII(verifier))) === challenge. */
export function verifyPkceS256(codeChallenge: string, codeVerifier: string): boolean {
  // RFC 7636 §4.1: 43..128 chars from the unreserved set.
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(codeVerifier)) return false
  const computed = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url')
  return safeEqual(computed, codeChallenge)
}
