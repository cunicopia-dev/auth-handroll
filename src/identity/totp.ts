/**
 * TOTP second factor. RFC 6238: SHA1, 6 digits, 30s step, ±1 step of clock
 * tolerance.
 *
 * Two things matter beyond "does the code match":
 *   - the secret is decrypted only for the length of one verification,
 *   - a code that verified once can never verify again. otpauth gives us the
 *     delta, we turn it into an absolute step, and the store refuses a step
 *     that is not strictly newer than the last one used.
 */
import { Secret, TOTP } from 'otpauth'
import { decryptSecret } from './crypto.js'

export const TOTP_PERIOD = 30
export const TOTP_DIGITS = 6
export const TOTP_WINDOW = 1
/** Only ever shown in the authenticator app; not part of the algorithm. */
export const DEFAULT_TOTP_ISSUER = 'C4'

export function makeTotp(secretBase32: string, label: string, issuer = DEFAULT_TOTP_ISSUER): TOTP {
  return new TOTP({
    issuer,
    label,
    algorithm: 'SHA1',
    digits: TOTP_DIGITS,
    period: TOTP_PERIOD,
    secret: Secret.fromBase32(secretBase32),
  })
}

/** A fresh 20-byte enrolment: the base32 secret plus its otpauth:// URI. */
export function newTotpSecret(label: string, issuer = DEFAULT_TOTP_ISSUER): { base32: string, uri: string } {
  const secret = new Secret({ size: 20 })
  const totp = new TOTP({
    issuer,
    label,
    algorithm: 'SHA1',
    digits: TOTP_DIGITS,
    period: TOTP_PERIOD,
    secret,
  })
  return { base32: secret.base32, uri: totp.toString() }
}

export function stepFor(timestampMs: number = Date.now()): number {
  return Math.floor(timestampMs / 1000 / TOTP_PERIOD)
}

/**
 * Check a submitted code against an encrypted secret.
 * Returns the absolute counter step the code belongs to, or null.
 */
export function verifyTotpCode(opts: {
  secretEnc: string
  masterSecret: string
  username: string
  code: string
  issuer?: string
  timestampMs?: number
}): number | null {
  const code = String(opts.code ?? '').replace(/\s+/g, '')
  if (!/^\d{6}$/.test(code)) return null

  let secretBase32: string
  try {
    secretBase32 = decryptSecret(opts.secretEnc, opts.masterSecret)
  }
  catch {
    // Wrong master secret or a tampered row. Never a successful login.
    return null
  }

  const at = opts.timestampMs ?? Date.now()
  const delta = makeTotp(secretBase32, opts.username, opts.issuer ?? DEFAULT_TOTP_ISSUER)
    .validate({ token: code, timestamp: at, window: TOTP_WINDOW })
  if (delta === null) return null
  return stepFor(at) + delta
}
