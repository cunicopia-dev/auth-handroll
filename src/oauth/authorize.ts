/**
 * The authorization endpoint's brain. GET /oauth/authorize and
 * POST /oauth/consent both run this, because the consent POST carries the
 * same attacker-reachable parameters and has to re-validate all of them —
 * the hidden fields in a form are input, not state.
 *
 * The one rule worth stating out loud: errors only travel back to a
 * redirect_uri once the client and that redirect_uri have been proven. Before
 * that point an error page is the only safe answer, because redirecting is
 * how you turn an authorization server into an open redirector.
 */
import { OIDC_SCOPE, scopeNames } from '../config.js'
import type { AuthRuntime } from '../runtime.js'
import type { AuthUser } from '../store/index.js'
import { CODE_PREFIX, hashToken, mintSecret } from '../tokens.js'
import { redirectUriMatches, resolveClient } from './clients.js'
import type { ResolvedClient } from './clients.js'
import { parseMaxAge, parsePrompt } from './prompt.js'
import type { PromptValue } from './prompt.js'
import { parseScope, scopesCover } from './scopes.js'

export interface AuthorizeParams {
  responseType: string
  clientId: string
  redirectUri: string
  scope: string
  state: string
  codeChallenge: string
  codeChallengeMethod: string
  resource: string
  // ── OpenID Connect ──────────────────────────────────────────────────
  /** Replayed verbatim into the id_token; the RP's replay defence. */
  nonce: string
  /** Space-delimited none / login / consent. */
  prompt: string
  /** Seconds. A session older than this counts as no session. */
  maxAge: string
  /** Prefilled into the username field. A hint, never a credential. */
  loginHint: string
  /** Only `query` is supported; anything else is a refusal, not a fallback. */
  responseMode: string
  /** Not supported; present means the request is refused, as discovery advertises. */
  request: string
  requestUri: string
  claims: string
}

export function readAuthorizeParams(src: Record<string, any>): AuthorizeParams {
  const s = (k: string) => String(src[k] ?? '').trim()
  return {
    responseType: s('response_type'),
    clientId: s('client_id'),
    redirectUri: s('redirect_uri'),
    scope: s('scope'),
    state: s('state'),
    codeChallenge: s('code_challenge'),
    codeChallengeMethod: s('code_challenge_method'),
    resource: s('resource'),
    nonce: s('nonce'),
    prompt: s('prompt'),
    maxAge: s('max_age'),
    loginHint: s('login_hint'),
    responseMode: s('response_mode'),
    request: s('request'),
    requestUri: s('request_uri'),
    claims: s('claims'),
  }
}

/** The authorize parameters, echoed into the consent form. */
export function authorizeFields(p: AuthorizeParams): Record<string, string> {
  return {
    response_type: p.responseType,
    client_id: p.clientId,
    redirect_uri: p.redirectUri,
    scope: p.scope,
    state: p.state,
    code_challenge: p.codeChallenge,
    code_challenge_method: p.codeChallengeMethod,
    resource: p.resource,
    nonce: p.nonce,
    prompt: p.prompt,
    max_age: p.maxAge,
    login_hint: p.loginHint,
    response_mode: p.responseMode,
  }
}

export type ValidatedAuthorize =
  | {
      ok: true
      client: ResolvedClient
      redirectUri: string
      scopes: string[]
      /** Parsed `prompt`, already known to be a valid combination. */
      prompt: PromptValue[]
      /** Parsed `max_age` in seconds, or null. */
      maxAge: number | null
      /** True when `openid` was asked for and granted. */
      oidc: boolean
      params: AuthorizeParams
    }
  /** Unsafe to redirect: show an HTML page instead. */
  | { ok: false, fatal: true, title: string, message: string, detail?: string }
  /** Safe to redirect: the client and redirect_uri checked out. */
  | { ok: false, fatal: false, redirectUri: string, error: string, description: string, state: string }

export async function validateAuthorize(rt: AuthRuntime, params: AuthorizeParams): Promise<ValidatedAuthorize> {
  const cfg = rt.config

  const resolved = await resolveClient(rt, params.clientId)
  if (!resolved.ok) {
    return {
      ok: false,
      fatal: true,
      title: 'Unknown client',
      message: resolved.error,
      detail: params.clientId ? `client_id: ${params.clientId}` : undefined,
    }
  }
  const client = resolved.client

  if (!params.redirectUri) {
    return { ok: false, fatal: true, title: 'Bad request', message: 'redirect_uri is required.' }
  }
  if (!redirectUriMatches(client, params.redirectUri, cfg.redirectOrigins)) {
    return {
      ok: false,
      fatal: true,
      title: 'Bad redirect URI',
      message: 'That redirect_uri is not registered for this client.',
      detail: `redirect_uri: ${params.redirectUri}`,
    }
  }

  // From here every failure is a redirect with an error code.
  const bounce = (error: string, description: string): ValidatedAuthorize =>
    ({ ok: false, fatal: false, redirectUri: params.redirectUri, error, description, state: params.state })

  if (params.responseType !== 'code') {
    return bounce('unsupported_response_type', 'only response_type=code is supported')
  }
  if (!params.codeChallenge) {
    return bounce('invalid_request', 'code_challenge is required (PKCE)')
  }
  if (params.codeChallengeMethod !== 'S256') {
    return bounce('invalid_request', 'code_challenge_method must be S256')
  }
  if (params.resource && params.resource.replace(/\/+$/, '') !== cfg.resource) {
    return bounce('invalid_target', `resource must be ${cfg.resource}`)
  }

  // RFC 9207 / OIDC: we only ever answer in the query string. Silently
  // downgrading a fragment request would send a code somewhere the RP is not
  // reading, and it would blame us.
  if (params.responseMode && params.responseMode !== 'query') {
    return bounce('invalid_request', 'only response_mode=query is supported')
  }
  // Discovery says request objects and the claims parameter are unsupported.
  // Keep that promise: an RP that carries nonce/max_age/prompt only inside a
  // request object must hear a refusal, not get a normal-looking flow.
  if (params.request) return bounce('request_not_supported', 'the request parameter is not supported')
  if (params.requestUri) return bounce('request_uri_not_supported', 'the request_uri parameter is not supported')
  if (params.claims) return bounce('invalid_request', 'the claims parameter is not supported')

  const prompt = parsePrompt(params.prompt)
  if (!prompt.ok) return bounce('invalid_request', prompt.error)

  const maxAge = parseMaxAge(params.maxAge)
  if (!maxAge.ok) return bounce('invalid_request', maxAge.error)

  const scopes = parseScope(params.scope, scopeNames(cfg), cfg.defaultScopes)
  if (!scopes.ok) {
    return bounce('invalid_scope', `unknown scope: ${scopes.unknown}`)
  }

  return {
    ok: true,
    client,
    redirectUri: params.redirectUri,
    scopes: scopes.scopes,
    prompt: prompt.values,
    maxAge: maxAge.maxAge,
    oidc: scopes.scopes.includes(OIDC_SCOPE),
    params,
  }
}

/** Has this user already said yes to at least these scopes for this client? */
export async function hasConsent(rt: AuthRuntime, userId: string, clientId: string, scopes: string[]): Promise<boolean> {
  const consent = await rt.store.getConsent(userId, clientId)
  return Boolean(consent && scopesCover(consent.scopes, scopes))
}

/**
 * Mint an authorization code and return the URL to redirect the browser to.
 * The code is 60s-lived, single use, and bound to the client, the redirect
 * URI, the scopes, the PKCE challenge and the resource.
 */
export async function issueCode(rt: AuthRuntime, opts: {
  user: AuthUser
  client: ResolvedClient
  redirectUri: string
  scopes: string[]
  params: AuthorizeParams
  ip: string | null
  /** When the browser session behind this code was established — the `auth_time` claim. */
  authTime?: Date | null
  /** That session's id — the `sid` claim. */
  sid?: string | null
}): Promise<string> {
  const cfg = rt.config
  const store = rt.store
  const code = mintSecret(CODE_PREFIX)

  await store.insertCode({
    codeHash: hashToken(code),
    clientId: opts.client.clientId,
    userId: opts.user.id,
    redirectUri: opts.redirectUri,
    scopes: opts.scopes,
    codeChallenge: opts.params.codeChallenge,
    codeChallengeMethod: 'S256',
    resource: opts.params.resource ? opts.params.resource.replace(/\/+$/, '') : cfg.resource,
    // The three facts an id_token needs and an access token cannot carry.
    nonce: opts.params.nonce || null,
    authTime: opts.authTime ?? null,
    sid: opts.sid ?? null,
    expiresAt: new Date(Date.now() + cfg.lifetimes.codeMs),
  })

  await store.logEvent({
    kind: 'code_issued',
    userId: opts.user.id,
    clientId: opts.client.clientId,
    ip: opts.ip,
    detail: { scopes: opts.scopes },
  })

  const url = new URL(opts.redirectUri)
  url.searchParams.set('code', code)
  if (opts.params.state) url.searchParams.set('state', opts.params.state)
  url.searchParams.set('iss', cfg.issuer)
  return url.toString()
}

/** Build the redirect for an authorization error (RFC 6749 §4.1.2.1). */
export function errorRedirect(rt: AuthRuntime, redirectUri: string, error: string, description: string, state: string): string {
  const url = new URL(redirectUri)
  url.searchParams.set('error', error)
  if (description) url.searchParams.set('error_description', description)
  if (state) url.searchParams.set('state', state)
  url.searchParams.set('iss', rt.config.issuer)
  return url.toString()
}
