/**
 * Client resolution.
 *
 * Three ways a client can exist, one shape out. Callers never branch on kind:
 *
 *   cimd   — client_id is an https URL that serves its own metadata document.
 *            Fetched on demand, cached in auth.oauth_clients for an hour.
 *   dcr    — registered through POST /oauth/register.
 *   static — a row somebody seeded by hand.
 *
 * Nothing here trusts a client_id far enough to make an outbound request
 * without checking the host against the redirect-origin allowlist first.
 */
import type { AuthRuntime } from '../runtime.js'
import type { ClientKind } from '../store/index.js'
import { mintSecret } from '../tokens.js'
import { CIMD_TTL_MS, cimdUrlAcceptable, fetchClientMetadata, looksLikeCimd, validateClientMetadata } from './cimd.js'
import { redirectUriAllowed } from './redirects.js'

export interface ResolvedClient {
  clientId: string
  kind: ClientKind
  name: string
  redirectUris: string[]
  tokenEndpointAuthMethod: string
  /** sha256 of the issued secret, or null for a public client. */
  clientSecretHash: string | null
  /** Where RP-initiated logout may send the browser afterwards. */
  postLogoutRedirectUris: string[]
}

export type ResolveResult =
  | { ok: true, client: ResolvedClient }
  | { ok: false, error: string }

/** Client ids we mint ourselves. 24 base64url chars of CSPRNG. */
export function mintDcrClientId(): string {
  return `dcr_${mintSecret('', 18).slice(0, 24)}`
}

export async function resolveClient(rt: AuthRuntime, clientId: string): Promise<ResolveResult> {
  const id = String(clientId ?? '').trim()
  if (!id) return { ok: false, error: 'client_id is required' }

  const cfg = rt.config
  const store = rt.store
  const cached = await store.getClient(id)

  if (cached?.disabled) return { ok: false, error: 'client is disabled' }

  if (!looksLikeCimd(id)) {
    if (!cached) return { ok: false, error: 'unknown client_id' }
    return {
      ok: true,
      client: {
        clientId: cached.clientId,
        kind: cached.kind,
        name: cached.name || cached.clientId,
        redirectUris: cached.redirectUris,
        tokenEndpointAuthMethod: cached.tokenEndpointAuthMethod,
        clientSecretHash: cached.clientSecretHash,
        postLogoutRedirectUris: cached.postLogoutRedirectUris,
      },
    }
  }

  // ── CIMD ────────────────────────────────────────────────────────────
  if (!cimdUrlAcceptable(id, cfg.redirectOrigins)) {
    return { ok: false, error: 'client_id URL is not on an allowed host' }
  }

  const fresh = cached?.fetchedAt && Date.now() - cached.fetchedAt.getTime() < CIMD_TTL_MS
  if (cached && fresh) {
    return {
      ok: true,
      client: {
        clientId: cached.clientId,
        kind: 'cimd',
        name: cached.name || new URL(id).hostname,
        redirectUris: cached.redirectUris,
        // A CIMD client is public by definition: there is no registration call
        // in which a secret could have been handed over.
        tokenEndpointAuthMethod: 'none',
        clientSecretHash: null,
        postLogoutRedirectUris: cached.postLogoutRedirectUris,
      },
    }
  }

  const fetched = await fetchClientMetadata(id)
  if (!fetched.ok) {
    // A stale-but-valid cached document beats failing the whole authorize
    // because chatgpt.com was briefly unreachable.
    if (cached) {
      await store.logEvent({ kind: 'cimd_fetched', clientId: id, detail: { ok: false, error: fetched.error, servedStale: true } })
      return {
        ok: true,
        client: {
          clientId: cached.clientId,
          kind: 'cimd',
          name: cached.name || new URL(id).hostname,
          redirectUris: cached.redirectUris,
          tokenEndpointAuthMethod: 'none',
          clientSecretHash: null,
          postLogoutRedirectUris: cached.postLogoutRedirectUris,
        },
      }
    }
    await store.logEvent({ kind: 'cimd_fetched', clientId: id, detail: { ok: false, error: fetched.error } })
    return { ok: false, error: fetched.error }
  }

  const valid = validateClientMetadata(id, fetched.doc, cfg.redirectOrigins)
  if (!valid.ok) {
    await store.logEvent({ kind: 'cimd_fetched', clientId: id, detail: { ok: false, error: valid.error } })
    return { ok: false, error: valid.error }
  }

  await store.upsertClient({
    clientId: id,
    kind: 'cimd',
    name: valid.metadata.name,
    redirectUris: valid.metadata.redirectUris,
    tokenEndpointAuthMethod: 'none',
    metadata: valid.metadata.raw,
    fetchedAt: new Date(),
  })
  await store.logEvent({
    kind: 'cimd_fetched',
    clientId: id,
    detail: { ok: true, redirectUris: valid.metadata.redirectUris.length },
  })

  return {
    ok: true,
    client: {
      clientId: id,
      kind: 'cimd',
      name: valid.metadata.name,
      redirectUris: valid.metadata.redirectUris,
      tokenEndpointAuthMethod: 'none',
      clientSecretHash: null,
      postLogoutRedirectUris: [],
    },
  }
}

/**
 * Exact string match, per RFC 6749 §3.1.2.3 — no prefix matching, no
 * normalisation. The allowlist check is belt to that suspenders in case a
 * stored row predates a tightened allowlist.
 */
export function redirectUriMatches(client: ResolvedClient, redirectUri: string, origins: string[]): boolean {
  if (!redirectUri) return false
  if (!client.redirectUris.includes(redirectUri)) return false
  return redirectUriAllowed(redirectUri, origins)
}
