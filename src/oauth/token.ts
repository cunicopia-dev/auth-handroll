/**
 * Token endpoint logic: authorization_code and refresh_token.
 *
 * Two reuse detectors, both of which assume a stolen credential rather than a
 * buggy client, because you cannot tell them apart from here:
 *
 *   - a second redemption of one authorization code revokes every token
 *     descended from it (the family id is derived from the code hash, so the
 *     lineage is findable without storing the code on every token row),
 *   - a second use of a rotated refresh token revokes the whole family.
 *
 * The honest client loses its session and reconnects. The thief gets nothing
 * and we get a `refresh_reuse_detected` row saying so.
 */
import { scopeNames } from '../config.js'
import type { AuthRuntime } from '../runtime.js'
import { ACCESS_PREFIX, REFRESH_PREFIX, familyIdForCode, hashToken, mintSecret, verifyPkceS256 } from '../tokens.js'
import { resolveClient } from './clients.js'
import { formatScope } from './scopes.js'

export interface TokenSuccess {
  access_token: string
  token_type: 'Bearer'
  expires_in: number
  refresh_token: string
  scope: string
}

export type TokenResult =
  | { ok: true, body: TokenSuccess }
  | { ok: false, status: number, error: string, description: string }

const bad = (status: number, error: string, description: string): TokenResult =>
  ({ ok: false, status, error, description })

async function issuePair(rt: AuthRuntime, opts: {
  userId: string
  clientId: string
  scopes: string[]
  resource: string | null
  familyId: string
  parentId: string | null
}): Promise<TokenSuccess> {
  const cfg = rt.config
  const store = rt.store

  const access = mintSecret(ACCESS_PREFIX)
  const refresh = mintSecret(REFRESH_PREFIX)
  const now = Date.now()

  await store.insertToken({
    kind: 'access',
    tokenHash: hashToken(access),
    userId: opts.userId,
    clientId: opts.clientId,
    scopes: opts.scopes,
    resource: opts.resource,
    familyId: opts.familyId,
    parentId: opts.parentId,
    expiresAt: new Date(now + cfg.lifetimes.accessMs),
  })
  await store.insertToken({
    kind: 'refresh',
    tokenHash: hashToken(refresh),
    userId: opts.userId,
    clientId: opts.clientId,
    scopes: opts.scopes,
    resource: opts.resource,
    familyId: opts.familyId,
    parentId: opts.parentId,
    expiresAt: new Date(now + cfg.lifetimes.refreshMs),
  })

  return {
    access_token: access,
    token_type: 'Bearer',
    expires_in: Math.floor(cfg.lifetimes.accessMs / 1000),
    refresh_token: refresh,
    scope: formatScope(opts.scopes),
  }
}

export async function handleTokenRequest(rt: AuthRuntime, body: Record<string, string>, ip: string | null): Promise<TokenResult> {
  const grantType = String(body.grant_type ?? '')
  if (grantType === 'authorization_code') return authorizationCodeGrant(rt, body, ip)
  if (grantType === 'refresh_token') return refreshTokenGrant(rt, body, ip)
  if (!grantType) return bad(400, 'invalid_request', 'grant_type is required')
  return bad(400, 'unsupported_grant_type', `unsupported grant_type: ${grantType}`)
}

async function authorizationCodeGrant(rt: AuthRuntime, body: Record<string, string>, ip: string | null): Promise<TokenResult> {
  const cfg = rt.config
  const store = rt.store

  const clientId = String(body.client_id ?? '').trim()
  const code = String(body.code ?? '')
  const redirectUri = String(body.redirect_uri ?? '')
  const verifier = String(body.code_verifier ?? '')

  if (!clientId) return bad(400, 'invalid_request', 'client_id is required')
  if (!code) return bad(400, 'invalid_request', 'code is required')
  if (!verifier) return bad(400, 'invalid_request', 'code_verifier is required')

  const client = await resolveClient(rt, clientId)
  if (!client.ok) return bad(401, 'invalid_client', client.error)

  const codeHash = hashToken(code)
  const row = await store.consumeCode(codeHash)

  if (!row) {
    // Either it never existed, or somebody is replaying one.
    if (await store.codeExists(codeHash)) {
      const familyId = familyIdForCode(codeHash)
      const revoked = await store.revokeFamily(familyId)
      await store.logEvent({
        kind: 'code_reuse_detected',
        clientId,
        ip,
        detail: { revokedTokens: revoked },
      })
      return bad(400, 'invalid_grant', 'authorization code has already been used')
    }
    return bad(400, 'invalid_grant', 'authorization code is invalid')
  }

  if (row.clientId !== clientId) {
    return bad(400, 'invalid_grant', 'authorization code was issued to a different client')
  }
  if (row.expiresAt.getTime() <= Date.now()) {
    return bad(400, 'invalid_grant', 'authorization code has expired')
  }
  if (redirectUri !== row.redirectUri) {
    return bad(400, 'invalid_grant', 'redirect_uri does not match the authorization request')
  }
  if (!verifyPkceS256(row.codeChallenge, verifier)) {
    return bad(400, 'invalid_grant', 'code_verifier does not match code_challenge')
  }
  const askedResource = String(body.resource ?? '').trim().replace(/\/+$/, '')
  if (askedResource && askedResource !== (row.resource ?? cfg.resource)) {
    return bad(400, 'invalid_target', `resource must be ${row.resource ?? cfg.resource}`)
  }

  const out = await issuePair(rt, {
    userId: row.userId,
    clientId,
    scopes: row.scopes,
    resource: row.resource ?? cfg.resource,
    familyId: familyIdForCode(codeHash),
    parentId: null,
  })

  await store.logEvent({
    kind: 'token_issued',
    userId: row.userId,
    clientId,
    ip,
    detail: { scopes: row.scopes, grant: 'authorization_code' },
  })
  return { ok: true, body: out }
}

async function refreshTokenGrant(rt: AuthRuntime, body: Record<string, string>, ip: string | null): Promise<TokenResult> {
  const store = rt.store
  const clientId = String(body.client_id ?? '').trim()
  const presented = String(body.refresh_token ?? '')

  if (!clientId) return bad(400, 'invalid_request', 'client_id is required')
  if (!presented) return bad(400, 'invalid_request', 'refresh_token is required')

  const token = await store.getTokenByHash(hashToken(presented))
  if (!token || token.kind !== 'refresh') return bad(400, 'invalid_grant', 'refresh token is invalid')
  if (token.clientId !== clientId) return bad(400, 'invalid_grant', 'refresh token was issued to a different client')

  if (token.revokedAt) {
    // Already rotated or explicitly revoked, and here it is again. Burn the
    // family: we cannot tell the honest client from the thief.
    const revoked = await store.revokeFamily(token.familyId)
    await store.logEvent({
      kind: 'refresh_reuse_detected',
      userId: token.userId,
      clientId,
      ip,
      detail: { familyId: token.familyId, revokedTokens: revoked },
    })
    return bad(400, 'invalid_grant', 'refresh token has been revoked')
  }
  if (token.expiresAt.getTime() <= Date.now()) {
    return bad(400, 'invalid_grant', 'refresh token has expired')
  }

  // Narrowing on refresh is allowed; widening is not. Keep it simple and
  // reuse the granted scopes unless the client asks for a subset.
  let scopes = token.scopes
  const asked = String(body.scope ?? '').trim()
  if (asked) {
    const requested = asked.split(/\s+/).filter(Boolean)
    const supported = scopeNames(rt.config)
    const bogus = requested.find(s => !supported.includes(s) || !token.scopes.includes(s))
    if (bogus) return bad(400, 'invalid_scope', `scope not granted: ${bogus}`)
    scopes = requested
  }

  // Rotate atomically: whoever wins the conditional revoke gets the new pair.
  // A concurrent loser sees the token as already revoked and burns the family.
  const won = await store.revokeToken(token.id)
  if (!won) {
    const revoked = await store.revokeFamily(token.familyId)
    await store.logEvent({
      kind: 'refresh_reuse_detected',
      userId: token.userId,
      clientId,
      ip,
      detail: { familyId: token.familyId, revokedTokens: revoked, race: true },
    })
    return bad(400, 'invalid_grant', 'refresh token has been revoked')
  }
  const out = await issuePair(rt, {
    userId: token.userId,
    clientId,
    scopes,
    resource: token.resource,
    familyId: token.familyId,
    parentId: token.id,
  })

  await store.logEvent({
    kind: 'token_refreshed',
    userId: token.userId,
    clientId,
    ip,
    detail: { familyId: token.familyId, scopes },
  })
  return { ok: true, body: out }
}

/**
 * RFC 7009. Always 200, even for a token we have never seen — telling a
 * caller whether a token existed is an oracle.
 */
export async function handleRevoke(rt: AuthRuntime, body: Record<string, string>, ip: string | null): Promise<void> {
  const presented = String(body.token ?? '')
  if (!presented) return
  const store = rt.store
  const token = await store.getTokenByHash(hashToken(presented))
  if (!token) return

  if (token.kind === 'refresh') {
    const n = await store.revokeFamily(token.familyId)
    await store.logEvent({
      kind: 'token_revoked',
      userId: token.userId,
      clientId: token.clientId,
      ip,
      detail: { kind: 'refresh', familyId: token.familyId, revokedTokens: n },
    })
    return
  }

  await store.revokeToken(token.id)
  await store.logEvent({
    kind: 'token_revoked',
    userId: token.userId,
    clientId: token.clientId,
    ip,
    detail: { kind: 'access', tokenId: token.id },
  })
}
