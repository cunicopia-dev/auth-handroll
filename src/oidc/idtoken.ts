/**
 * Minting an id_token, and reading one back.
 *
 * The signed JWT is the one thing this server hands out that is *not* opaque:
 * an id_token is meant to be read by the client, verified against the JWKS,
 * and then thrown away. It is never a credential here — access is still an
 * opaque token and a database lookup — so nothing in this package ever accepts
 * an id_token as authorization. The only place one comes back in is
 * `id_token_hint` on logout, and that is a hint, not a grant.
 */
import { SignJWT, importJWK, jwtVerify } from 'jose'
import type { JWTPayload } from 'jose'
import type { AuthRuntime } from '../runtime.js'
import type { AuthUser } from '../store/index.js'
import { buildIdTokenClaims, buildProfileClaims } from './claims.js'
import type { IdTokenInput, ProfileClaims } from './claims.js'
import { currentSigningKey, privateKeyOf, publishable } from './keys.js'

/** Look up whatever the scopes entitle the client to know about the user. */
export async function profileFor(rt: AuthRuntime, user: AuthUser, scopes: string[]): Promise<ProfileClaims> {
  if (!scopes.includes('email') && !scopes.includes('profile')) return {}
  const identities = await rt.store.listFederatedIdentities(user.id)
  return buildProfileClaims(user, identities, scopes)
}

/** Sign a claim set with the current key, kid in the header. */
export async function signIdToken(rt: AuthRuntime, claims: Record<string, any>): Promise<string> {
  const key = await currentSigningKey(rt)
  const privateKey = await privateKeyOf(rt, key)
  return new SignJWT(claims as JWTPayload)
    .setProtectedHeader({ alg: key.alg, kid: key.kid, typ: 'JWT' })
    .sign(privateKey)
}

export interface IssueIdTokenOptions extends Omit<IdTokenInput, 'issuer' | 'subject' | 'profile'> {
  user: AuthUser
}

/** The whole job: gather the profile claims, build the set, sign it. */
export async function issueIdToken(rt: AuthRuntime, opts: IssueIdTokenOptions): Promise<string> {
  const profile = await profileFor(rt, opts.user, opts.scopes)
  const claims = buildIdTokenClaims({
    ...opts,
    issuer: rt.config.issuer,
    subject: opts.user.id,
    profile,
  })
  return signIdToken(rt, claims)
}

/** A century, in seconds: `id_token_hint` is a hint, not a live credential. */
const HINT_CLOCK_TOLERANCE_S = 100 * 365 * 24 * 60 * 60

export type IdTokenCheck =
  | { ok: true, claims: JWTPayload }
  | { ok: false, reason: string }

/**
 * Verify an id_token we minted, against the keys we still publish.
 *
 * Used only by `end_session` for `id_token_hint`, so expiry is deliberately
 * not fatal: an RP logging a user out is usually holding a token that has just
 * expired, and refusing it would mean refusing to log anyone out.
 */
export async function verifyOurIdToken(rt: AuthRuntime, token: string): Promise<IdTokenCheck> {
  const rows = publishable(await rt.store.listSigningKeys())
  if (!rows.length) return { ok: false, reason: 'no signing keys' }

  for (const row of rows) {
    try {
      const key = await importJWK(row.publicJwk as any, row.alg)
      const { payload } = await jwtVerify(token, key as any, {
        issuer: rt.config.issuer,
        algorithms: [row.alg],
        // An RP logs out with the token it has, which is usually the expired one.
        clockTolerance: HINT_CLOCK_TOLERANCE_S,
      })
      return { ok: true, claims: payload }
    }
    catch {
      // Wrong key, or not ours at all. Try the next one.
    }
  }
  return { ok: false, reason: 'signature does not match any published key' }
}
