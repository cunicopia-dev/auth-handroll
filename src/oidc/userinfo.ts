/**
 * The UserInfo endpoint (OIDC Core §5.3).
 *
 * It answers with the same claims the id_token carried, from the same builder,
 * gated by the same scopes — a UserInfo response that disagreed with the
 * id_token would be the worst kind of bug, because both are "true" and the
 * client has no way to choose.
 *
 * `sub` is always there. It is the whole point: the response is only
 * meaningful to a client that can check it against the `sub` it already has.
 */
import type { AuthRuntime } from '../runtime.js'
import { buildProfileClaims } from './claims.js'

export type UserInfoResult =
  | { ok: true, claims: Record<string, any> }
  | { ok: false, status: number, error: string, description: string }

/**
 * Build the response for an access token that has already been proven to
 * carry the `openid` scope.
 */
export async function userInfoFor(rt: AuthRuntime, userId: string, scopes: string[]): Promise<UserInfoResult> {
  const user = await rt.store.getUserById(userId)
  if (!user || user.disabled) {
    return { ok: false, status: 401, error: 'invalid_token', description: 'the account behind this token is gone' }
  }
  const identities = await rt.store.listFederatedIdentities(user.id)
  return {
    ok: true,
    claims: { sub: user.id, ...buildProfileClaims(user, identities, scopes) },
  }
}
