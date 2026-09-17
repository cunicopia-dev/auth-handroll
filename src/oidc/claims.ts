/**
 * What an id_token says, and where each claim comes from.
 *
 * Everything here is pure: given a user row, whatever provider identities are
 * linked, the granted scopes and the session facts, it produces the claim
 * object. The signing happens next door in idtoken.ts, and the same profile
 * builder backs /oauth/userinfo — a UserInfo response that disagreed with the
 * id_token would be worse than no UserInfo at all.
 *
 * Imported by tests directly.
 */
import { createHash } from 'node:crypto'
import type { AuthUser, FederatedIdentity } from '../store/index.js'

/** An hour, same as an access token. */
export const ID_TOKEN_TTL_MS = 60 * 60 * 1000

/**
 * OIDC Core §3.1.3.6 `at_hash`: the left-most half of the SHA-256 of the
 * access token, base64url. For ES256 that is 128 bits — 16 bytes.
 *
 * A client that checks it can tell that the access token it holds came with
 * this id_token and not another one.
 */
export function atHash(accessToken: string): string {
  return createHash('sha256').update(accessToken, 'ascii').digest().subarray(0, 16).toString('base64url')
}

/** Seconds since the epoch, floored. Every OIDC time claim is one of these. */
export function unixTime(value: Date | number): number {
  return Math.floor((value instanceof Date ? value.getTime() : value) / 1000)
}

export interface ProfileClaims {
  email?: string
  email_verified?: boolean
  name?: string
  preferred_username?: string
  updated_at?: number
}

/**
 * The scope-gated claims about the human.
 *
 * `email` prefers a linked provider identity, because that address was proven
 * by somebody else; `email_verified` is only true for such an identity. The
 * column on the user row is an operator-set convenience and is never claimed
 * as verified. With neither, the claim is simply absent — an absent claim is
 * honest, an empty string is not.
 */
export function buildProfileClaims(
  user: Pick<AuthUser, 'username' | 'email' | 'name' | 'createdAt'>,
  identities: FederatedIdentity[],
  scopes: string[],
): ProfileClaims {
  const out: ProfileClaims = {}

  if (scopes.includes('email')) {
    const verified = identities.find(i => i.emailVerified && i.email)
    if (verified?.email) {
      out.email = verified.email
      out.email_verified = true
    }
    else {
      const linked = identities.find(i => i.email)
      const email = linked?.email ?? user.email ?? null
      if (email) {
        out.email = email
        out.email_verified = false
      }
    }
  }

  if (scopes.includes('profile')) {
    out.preferred_username = user.username
    if (user.name) out.name = user.name
    // There is no updated_at column; the account's own creation is the only
    // honest "this profile has not changed since" instant we hold.
    out.updated_at = unixTime(user.createdAt)
  }

  return out
}

export interface IdTokenInput {
  issuer: string
  /** The user id. Stable for the life of the account, and never the email. */
  subject: string
  /** The client the token is for. */
  audience: string
  /** Granted scopes. `email` and `profile` decide what profile claims travel. */
  scopes: string[]
  /** The RP's nonce, when the authorization request carried one. */
  nonce?: string | null
  /** When the human actually authenticated. */
  authTime?: Date | null
  /** The browser session behind it. */
  sid?: string | null
  /** The access token issued alongside, for at_hash. */
  accessToken?: string | null
  profile?: ProfileClaims
  now?: number
  ttlMs?: number
}

/**
 * Assemble the claim set. Order of keys does not matter; presence does —
 * every optional claim is omitted rather than set to null, because a JWT with
 * `"email": null` reads as "the OP says your email is nothing".
 */
export function buildIdTokenClaims(input: IdTokenInput): Record<string, any> {
  const now = input.now ?? Date.now()
  const iat = unixTime(now)
  const claims: Record<string, any> = {
    iss: input.issuer,
    sub: input.subject,
    aud: input.audience,
    iat,
    exp: unixTime(now + (input.ttlMs ?? ID_TOKEN_TTL_MS)),
  }
  if (input.authTime) claims.auth_time = unixTime(input.authTime)
  if (input.nonce) claims.nonce = input.nonce
  if (input.accessToken) claims.at_hash = atHash(input.accessToken)
  if (input.sid) claims.sid = input.sid
  return { ...claims, ...(input.profile ?? {}) }
}
