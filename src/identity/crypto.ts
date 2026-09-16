/**
 * Key derivation and at-rest encryption for the identity layer.
 *
 * One master secret (the session secret) and HKDF-SHA256 with a per-purpose
 * info string, so the TOTP encryption key and the CSRF signing key are
 * independent even though they share a root.
 *
 * The TOTP secret is the only thing in the system stored reversibly — TOTP
 * verification needs the shared secret back. AES-256-GCM, fresh 12-byte IV
 * per write, wire format `v1.<iv>.<tag>.<ciphertext>` in base64url.
 *
 * SALT is a domain separator, not a secret. It is frozen: changing it makes
 * every existing TOTP enrolment stop verifying.
 */
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto'

export const SALT = 'c4-auth-v1'

export function deriveKey(secret: string, info: string): Buffer {
  return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), Buffer.from(SALT, 'utf8'), Buffer.from(info, 'utf8'), 32))
}

export function encryptSecret(plaintext: string, masterSecret: string): string {
  const key = deriveKey(masterSecret, 'totp-secret')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return `v1.${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`
}

export function decryptSecret(blob: string, masterSecret: string): string {
  const parts = String(blob).split('.')
  if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('bad encrypted secret format')
  const key = deriveKey(masterSecret, 'totp-secret')
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(parts[1], 'base64url'))
  decipher.setAuthTag(Buffer.from(parts[2], 'base64url'))
  return Buffer.concat([decipher.update(Buffer.from(parts[3], 'base64url')), decipher.final()]).toString('utf8')
}

/** CSRF token bound to whatever string identifies the form's context. */
export function signCsrf(context: string, masterSecret: string): string {
  return createHmac('sha256', deriveKey(masterSecret, 'csrf')).update(context).digest('base64url')
}

/**
 * Encrypt a JSON value for a round trip through the client — the federated
 * sign-in flow parks its state, PKCE verifier and nonce in a cookie rather
 * than in a server-side table.
 *
 * Same AES-256-GCM shape as encryptSecret, but keyed per `purpose` so a blob
 * sealed for one thing cannot be opened as another, and authenticated, so a
 * tampered cookie is indistinguishable from a missing one.
 */
export function sealJson(value: unknown, masterSecret: string, purpose: string): string {
  const key = deriveKey(masterSecret, `seal:${purpose}`)
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return `v1.${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`
}

/** The inverse. Null — never a throw — for anything that does not open cleanly. */
export function openJson<T>(blob: unknown, masterSecret: string, purpose: string): T | null {
  const parts = String(blob ?? '').split('.')
  if (parts.length !== 4 || parts[0] !== 'v1') return null
  try {
    const key = deriveKey(masterSecret, `seal:${purpose}`)
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(parts[1], 'base64url'))
    decipher.setAuthTag(Buffer.from(parts[2], 'base64url'))
    const plain = Buffer.concat([decipher.update(Buffer.from(parts[3], 'base64url')), decipher.final()]).toString('utf8')
    return JSON.parse(plain) as T
  }
  catch {
    return null
  }
}
