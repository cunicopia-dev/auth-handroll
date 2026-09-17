/**
 * The keys that sign id_tokens.
 *
 * One ES256 (P-256) key pair, generated on the first request that needs it and
 * kept in `auth.signing_keys`. The private half is a PKCS8 PEM sealed with
 * AES-256-GCM under its own HKDF purpose, so the database holds ciphertext and
 * a dump is not a signing oracle. The imported private key is cached in memory
 * per process; which kid is *current* is re-read every time, so a rotation done
 * by the CLI takes effect on the next token without a restart.
 *
 * Rotation is additive: the new key becomes current and the old one gets a
 * retired_at. The JWKS keeps publishing a retired key for 24 hours, which is
 * longer than an id_token lives, so nothing in flight breaks.
 */
import { createHash } from 'node:crypto'
import {
  calculateJwkThumbprint,
  exportJWK,
  exportPKCS8,
  generateKeyPair,
  importPKCS8,
} from 'jose'
import type { CryptoKey, JWK } from 'jose'
import { openJson, sealJson } from '../identity/crypto.js'
import type { AuthRuntime } from '../runtime.js'
import type { SigningKeyRecord } from '../store/index.js'

/** The only algorithm this server signs with. */
export const SIGNING_ALG = 'ES256'

/** How long a retired key stays in the JWKS. Longer than an id_token lives. */
export const RETIRED_PUBLISH_MS = 24 * 60 * 60 * 1000

/** HKDF purpose for the at-rest key encryption. Frozen: changing it orphans every stored key. */
export const KEY_SEAL_PURPOSE = 'signing-key'

/**
 * A short, stable key id: sha256 of the JWK thumbprint, base64url, 16 chars.
 * It is derived from the public key, so the same key always gets the same kid.
 */
export function kidFor(thumbprint: string): string {
  return createHash('sha256').update(thumbprint, 'utf8').digest('base64url').slice(0, 16)
}

/** The public half as the JWKS publishes it: no private members, ever. */
export function publicJwkOf(jwk: JWK, kid: string): Record<string, any> {
  return {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    y: jwk.y,
    kid,
    alg: SIGNING_ALG,
    use: 'sig',
  }
}

export interface GeneratedKey {
  kid: string
  alg: string
  publicJwk: Record<string, any>
  /** PKCS8 PEM. The caller seals it; it is never written anywhere in the clear. */
  privatePem: string
}

/** Make a fresh ES256 pair. Pure apart from the CSPRNG. */
export async function generateSigningKey(): Promise<GeneratedKey> {
  const { publicKey, privateKey } = await generateKeyPair(SIGNING_ALG, { extractable: true })
  const jwk = await exportJWK(publicKey)
  const kid = kidFor(await calculateJwkThumbprint(jwk, 'sha256'))
  return {
    kid,
    alg: SIGNING_ALG,
    publicJwk: publicJwkOf(jwk, kid),
    privatePem: await exportPKCS8(privateKey),
  }
}

/** Imported private keys, by kid. A key never changes, so this never goes stale. */
const imported = new Map<string, CryptoKey>()

/** One generation at a time per process, so two concurrent first requests make one key. */
let generating: Promise<SigningKeyRecord> | null = null

async function createCurrent(rt: AuthRuntime): Promise<SigningKeyRecord> {
  const made = await generateSigningKey()
  const row = await rt.store.insertSigningKey({
    kid: made.kid,
    alg: made.alg,
    publicJwk: made.publicJwk,
    privateEnc: sealJson(made.privatePem, rt.config.sessionSecret, KEY_SEAL_PURPOSE),
    isCurrent: true,
  })
  await rt.store.markSigningKeyCurrent(made.kid)
  await rt.store.logEvent({ kind: 'signing_key_created', detail: { kid: made.kid, alg: made.alg } })
  return { ...row, isCurrent: true }
}

/**
 * The key to sign with. Generates one the first time anything asks, then just
 * reads the current row — a `handroll keys rotate` is picked up immediately.
 */
export async function currentSigningKey(rt: AuthRuntime): Promise<SigningKeyRecord> {
  const rows = await rt.store.listSigningKeys()
  const current = rows.find(k => k.isCurrent && !k.retiredAt)
  if (current) return current

  if (!generating) {
    generating = createCurrent(rt).finally(() => { generating = null })
  }
  return generating
}

/** The imported private key for a stored row, cached per process. */
export async function privateKeyOf(rt: AuthRuntime, row: SigningKeyRecord): Promise<CryptoKey> {
  const cached = imported.get(row.kid)
  if (cached) return cached
  const pem = openJson<string>(row.privateEnc, rt.config.sessionSecret, KEY_SEAL_PURPOSE)
  if (!pem) {
    throw new Error(`handroll: signing key ${row.kid} will not decrypt (wrong session secret?)`)
  }
  const key = await importPKCS8(pem, row.alg || SIGNING_ALG, { extractable: false })
  imported.set(row.kid, key)
  return key
}

/** Which keys the JWKS publishes: live ones, plus anything retired inside the window. */
export function publishable(rows: SigningKeyRecord[], now = Date.now()): SigningKeyRecord[] {
  return rows.filter(k => !k.retiredAt || now - k.retiredAt.getTime() < RETIRED_PUBLISH_MS)
}

/** The JWKS document. Public members only. */
export async function jwksDocument(rt: AuthRuntime): Promise<{ keys: Record<string, any>[] }> {
  await currentSigningKey(rt)
  const rows = await rt.store.listSigningKeys()
  return { keys: publishable(rows).map(k => k.publicJwk) }
}

/**
 * Generate a new current key and retire the outgoing one. The old key keeps
 * signing nothing but keeps verifying everything for another 24 hours.
 */
export async function rotateSigningKey(rt: AuthRuntime): Promise<{ created: SigningKeyRecord, retired: string[] }> {
  const before = await rt.store.listSigningKeys()
  const outgoing = before.filter(k => k.isCurrent && !k.retiredAt)
  const created = await createCurrent(rt)
  for (const old of outgoing) {
    if (old.kid === created.kid) continue
    await rt.store.retireSigningKey(old.kid)
  }
  await rt.store.logEvent({
    kind: 'signing_key_rotated',
    detail: { kid: created.kid, retired: outgoing.map(k => k.kid) },
  })
  return { created, retired: outgoing.map(k => k.kid) }
}

/** Tests and long-lived admin processes only. */
export function resetKeyCache(): void {
  imported.clear()
  generating = null
}
