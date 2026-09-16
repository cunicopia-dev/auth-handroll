/**
 * Dynamic client registration, RFC 7591.
 *
 * Open registration on a single-user server is only safe because a client id
 * buys nothing on its own: no secret is issued, every redirect target has to
 * sit on the allowlist, and the human still has to log in and approve the
 * consent screen before a token exists. The rate limit is there to stop the
 * table filling with junk, not to stop an attack.
 */
import type { AuthRuntime } from '../runtime.js'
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

  const authMethod = body.token_endpoint_auth_method ?? 'none'
  if (authMethod !== 'none') {
    return { ok: false, status: 400, error: 'invalid_client_metadata', description: 'only token_endpoint_auth_method "none" is supported' }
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

  await store.upsertClient({
    clientId,
    kind: 'dcr',
    name: clientName,
    redirectUris,
    tokenEndpointAuthMethod: 'none',
    metadata: {
      client_name: clientName,
      grant_types: grantTypes,
      response_types: responseTypes,
      client_uri: typeof body.client_uri === 'string' ? body.client_uri.slice(0, 500) : undefined,
      client_id_issued_at: issuedAt,
    },
    fetchedAt: null,
  })
  await store.logEvent({ kind: 'client_registered', clientId, ip, detail: { clientName, redirectUris } })

  return {
    ok: true,
    body: {
      client_id: clientId,
      client_id_issued_at: issuedAt,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: 'none',
      grant_types: grantTypes,
      response_types: responseTypes,
      client_name: clientName,
    },
  }
}
