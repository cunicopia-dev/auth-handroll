/**
 * Dynamic client registration, RFC 7591.
 *
 * Open registration on a single-user server is only safe because a client id
 * buys nothing on its own: every redirect target has to sit on the allowlist,
 * and the human still has to log in and approve the consent screen before a
 * token exists. The rate limit is there to stop the table filling with junk,
 * not to stop an attack.
 *
 * A client may ask to be confidential. It then gets a secret in the 201 and
 * nowhere else — the row keeps sha256 of it — and it has to present that
 * secret at the token endpoint from then on. That buys it nothing extra here;
 * it is for relying parties whose own frameworks expect one.
 */
import type { AuthRuntime } from '../runtime.js'
import { parsePostLogoutRedirectUris } from '../oidc/logout.js'
import { CLIENT_AUTH_METHODS, hashClientSecret, isConfidentialMethod, mintClientSecret } from './clientauth.js'
import { mintDcrClientId } from './clients.js'
import { redirectUriAllowed } from './redirects.js'

export const REGISTRATIONS_PER_HOUR = 10

const OUR_GRANTS = ['authorization_code', 'refresh_token']

export type RegisterResult =
  | { ok: true, body: Record<string, any> }
  | { ok: false, status: number, error: string, description: string }

export async function handleRegister(rt: AuthRuntime, body: any, ip: string | null): Promise<RegisterResult> {
  const cfg = rt.config
  const store = rt.store

  const since = new Date(Date.now() - 60 * 60 * 1000)
  if (await store.countRecentRegistrations(ip, since) >= REGISTRATIONS_PER_HOUR) {
    return { ok: false, status: 429, error: 'invalid_client_metadata', description: 'too many registrations, try again later' }
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, status: 400, error: 'invalid_client_metadata', description: 'body must be a JSON object' }
  }

  const uris = body.redirect_uris
  if (!Array.isArray(uris) || uris.length === 0) {
    return { ok: false, status: 400, error: 'invalid_redirect_uri', description: 'redirect_uris is required' }
  }
  if (uris.length > 10) {
    return { ok: false, status: 400, error: 'invalid_redirect_uri', description: 'too many redirect_uris' }
  }
  const redirectUris: string[] = []
  for (const uri of uris) {
    if (typeof uri !== 'string' || !redirectUriAllowed(uri, cfg.redirectOrigins)) {
      return {
        ok: false,
        status: 400,
        error: 'invalid_redirect_uri',
        description: `redirect_uri is not on an allowed origin: ${typeof uri === 'string' ? uri : '(non-string)'}`,
      }
    }
    if (!redirectUris.includes(uri)) redirectUris.push(uri)
  }

  const authMethod = String(body.token_endpoint_auth_method ?? 'none')
  if (!CLIENT_AUTH_METHODS.includes(authMethod)) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_client_metadata',
      description: `unsupported token_endpoint_auth_method: ${authMethod} (supported: ${CLIENT_AUTH_METHODS.join(', ')})`,
    }
  }

  const postLogout = parsePostLogoutRedirectUris(body.post_logout_redirect_uris, cfg.redirectOrigins)
  if (!postLogout.ok) {
    return { ok: false, status: 400, error: 'invalid_redirect_uri', description: postLogout.error }
  }

  const grantTypes: string[] = Array.isArray(body.grant_types) && body.grant_types.length
    ? body.grant_types.map(String)
    : [...OUR_GRANTS]
  const badGrant = grantTypes.find(g => !OUR_GRANTS.includes(g))
  if (badGrant) {
    return { ok: false, status: 400, error: 'invalid_client_metadata', description: `unsupported grant_type: ${badGrant}` }
  }

  const responseTypes: string[] = Array.isArray(body.response_types) && body.response_types.length
    ? body.response_types.map(String)
    : ['code']
  if (responseTypes.length !== 1 || responseTypes[0] !== 'code') {
    return { ok: false, status: 400, error: 'invalid_client_metadata', description: 'only response_types ["code"] is supported' }
  }

  const clientName = typeof body.client_name === 'string' && body.client_name.trim()
    ? body.client_name.trim().slice(0, 200)
    : 'Unnamed client'

  const clientId = mintDcrClientId()
  const issuedAt = Math.floor(Date.now() / 1000)
  // The only moment this string exists outside the client. The row gets sha256.
  const clientSecret = isConfidentialMethod(authMethod) ? mintClientSecret() : null

  await store.upsertClient({
    clientId,
    kind: 'dcr',
    name: clientName,
    redirectUris,
    tokenEndpointAuthMethod: authMethod,
    clientSecretHash: clientSecret ? hashClientSecret(clientSecret) : null,
    postLogoutRedirectUris: postLogout.uris,
    metadata: {
      client_name: clientName,
      grant_types: grantTypes,
      response_types: responseTypes,
      client_uri: typeof body.client_uri === 'string' ? body.client_uri.slice(0, 500) : undefined,
      client_id_issued_at: issuedAt,
    },
    fetchedAt: null,
  })
  await store.logEvent({
    kind: 'client_registered',
    clientId,
    ip,
    detail: { clientName, redirectUris, authMethod, postLogoutRedirectUris: postLogout.uris.length },
  })

  const out: Record<string, any> = {
    client_id: clientId,
    client_id_issued_at: issuedAt,
    redirect_uris: redirectUris,
    token_endpoint_auth_method: authMethod,
    grant_types: grantTypes,
    response_types: responseTypes,
    client_name: clientName,
  }
  if (postLogout.uris.length) out.post_logout_redirect_uris = postLogout.uris
  if (clientSecret) {
    out.client_secret = clientSecret
    // RFC 7591 §3.2.1: 0 means it does not expire. We have no rotation story
    // for client secrets, and saying "3600" when nothing enforces it is worse.
    out.client_secret_expires_at = 0
  }
  return { ok: true, body: out }
}
