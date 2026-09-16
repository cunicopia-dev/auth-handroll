/**
 * The acceptance test, as a library.
 *
 * It drives a real running server the way ChatGPT does: discovery in both
 * well-known spellings, dynamic registration, login with a TOTP code, consent,
 * code exchange, refresh rotation, reuse detection, revocation, PKCE failures,
 * the bearer rejection shape, and the 401 challenge on the protected resource.
 *
 * This is the list the connectors effectively impose. If every check here
 * passes, ChatGPT and Claude connect; if one fails, one of them says
 * "connection failed" and tells you nothing else.
 *
 * With `createUser`, it makes a throwaway account through the handroll CLI and
 * deletes it on the way out, including when an assertion fails.
 */
import { execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import process from 'node:process'
import { Secret, TOTP } from 'otpauth'

export interface ConformanceOptions {
  /** Public origin of the authorization server. */
  issuer: string
  /** Canonical resource URL access tokens are bound to. Defaults to `${issuer}/mcp`. */
  resource?: string
  /** An account that already exists. Omit with `createUser`. */
  username?: string
  password?: string
  /** Base32 TOTP secret for that account. */
  totpSecret?: string
  /** What the authenticator app calls the issuer. Default 'C4'. */
  totpIssuer?: string
  /** Make and delete a throwaway smoke-xxxx account. Needs database env. */
  createUser?: boolean
  /** Only used with createUser; otherwise the CLI's own env resolution applies. */
  dbUrl?: string
  sessionSecret?: string
  schema?: string
  /**
   * Base URL of the Google the server is pointed at — the real one, or a fake
   * stood up by a harness. When set, the federated start route is checked too.
   */
  googleBase?: string
  /** Name of the session cookie. Default 'c4_auth'. */
  sessionCookie?: string
  /** The scopes to ask for. Defaults to what the AS metadata advertises. */
  scopes?: string[]
  log?: (line: string) => void
}

export interface ConformanceResult {
  checks: number
  passed: boolean
  failure?: string
}

const CLI_BIN = fileURLToPath(new URL('../cli/bin.js', import.meta.url))

/** Absolute path of the `handroll` CLI this build ships, for host harnesses. */
export function cliPath(): string {
  return CLI_BIN
}

export async function runConformance(opts: ConformanceOptions): Promise<ConformanceResult> {
  const log = opts.log ?? ((line: string) => console.log(line))
  const BASE = opts.issuer.replace(/\/+$/, '')
  const RESOURCE = (opts.resource || `${BASE}/mcp`).replace(/\/+$/, '')
  const REDIRECT = 'http://127.0.0.1:9/cb'

  let checks = 0
  function ok(label: string, condition: unknown, extra?: unknown): void {
    checks++
    if (condition) {
      log(`  ok   ${label}`)
      return
    }
    log(`  FAIL ${label}${extra === undefined ? '' : ` — ${JSON.stringify(extra)}`}`)
    throw new Error(`assertion failed: ${label}`)
  }
  function step(label: string): void {
    log(`\n# ${label}`)
  }

  // ── cookie jar ──────────────────────────────────────────────────────
  const jar = new Map<string, string>()
  function storeCookies(res: Response): void {
    const raw = typeof (res.headers as any).getSetCookie === 'function' ? (res.headers as any).getSetCookie() : []
    for (const line of raw as string[]) {
      const [pair] = line.split(';')
      const idx = pair.indexOf('=')
      if (idx <= 0) continue
      const name = pair.slice(0, idx).trim()
      const value = pair.slice(idx + 1).trim()
      if (!value) jar.delete(name)
      else jar.set(name, value)
    }
  }
  function cookieHeader(): string {
    return [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
  }

  async function call(path: string, options: RequestInit & { noCookies?: boolean } = {}): Promise<Response> {
    const headers: Record<string, string> = { ...((options.headers as Record<string, string>) || {}) }
    if (jar.size && !options.noCookies) headers.cookie = cookieHeader()
    const res = await fetch(path.startsWith('http') ? path : `${BASE}${path}`, {
      ...options,
      headers,
      redirect: 'manual',
    })
    storeCookies(res)
    return res
  }

  const form = (body: Record<string, string>): RequestInit => ({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(body).toString(),
  })
  const json = (body: unknown): RequestInit => ({
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })

  function hiddenFields(html: string): Record<string, string> {
    const out: Record<string, string> = {}
    for (const tag of html.match(/<input[^>]*type="hidden"[^>]*>/g) ?? []) {
      const name = /name="([^"]*)"/.exec(tag)?.[1]
      const value = /value="([^"]*)"/.exec(tag)?.[1] ?? ''
      if (name) out[name] = value.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    }
    return out
  }

  // ── the account under test ──────────────────────────────────────────
  const cliEnv: NodeJS.ProcessEnv = { ...process.env }
  if (opts.dbUrl) cliEnv.HANDROLL_DB_URL = opts.dbUrl
  if (opts.sessionSecret) cliEnv.HANDROLL_SESSION_SECRET = opts.sessionSecret

  function cli(args: string[], input?: string): string {
    const extra: string[] = []
    if (opts.schema) extra.push('--schema', opts.schema)
    if (opts.totpIssuer) extra.push('--totp-issuer', opts.totpIssuer)
    return execFileSync('node', [CLI_BIN, ...args, ...extra], { input, encoding: 'utf8', env: cliEnv })
  }

  const throwaway = opts.createUser === true
  const username = throwaway ? `smoke-${randomBytes(4).toString('hex')}` : String(opts.username ?? '')
  const password = throwaway ? `pw-${randomBytes(12).toString('base64url')}` : String(opts.password ?? '')
  let base32 = String(opts.totpSecret ?? '')
  let created = false

  if (!throwaway && (!username || !password || !base32)) {
    throw new Error('conformance needs --username, --password and --totp-secret (or --create-user)')
  }

  async function runChecks(): Promise<void> {
    if (throwaway) {
      step(`create throwaway user ${username}`)
      const out = cli(['user', 'create', username, '--password-stdin'], password)
      created = true
      base32 = /secret \(base32\): (\S+)/.exec(out)?.[1] ?? ''
      ok('CLI printed an otpauth:// URI', /otpauth:\/\/totp\//.test(out))
      ok('CLI printed a base32 secret', Boolean(base32))
      ok('CLI never printed the password or a hash', !out.includes(password) && !out.includes('$argon2'))
    }

    const totp = new TOTP({
      issuer: opts.totpIssuer ?? 'C4',
      label: username,
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret: Secret.fromBase32(base32),
    })

    // ── discovery ─────────────────────────────────────────────────────
    step('discovery documents')
    const prm = await call('/.well-known/oauth-protected-resource')
    const prmBody: any = await prm.json()
    ok('protected resource 200', prm.status === 200, prm.status)
    ok('resource matches config', prmBody.resource === RESOURCE, prmBody.resource)
    ok('authorization_servers points at the issuer', prmBody.authorization_servers?.[0] === BASE, prmBody.authorization_servers)
    ok('scopes_supported', Array.isArray(prmBody.scopes_supported) && prmBody.scopes_supported.length > 0, prmBody.scopes_supported)
    ok('bearer_methods_supported header', JSON.stringify(prmBody.bearer_methods_supported) === JSON.stringify(['header']))
    ok('resource_name present', typeof prmBody.resource_name === 'string' && prmBody.resource_name.length > 0, prmBody.resource_name)
    ok('policy + tos URIs present', Boolean(prmBody.resource_policy_uri && prmBody.resource_tos_uri))

    const prmMcp = await call('/.well-known/oauth-protected-resource/mcp')
    ok('/mcp spelling is the same document', JSON.stringify(await prmMcp.json()) === JSON.stringify(prmBody))

    const asm = await call('/.well-known/oauth-authorization-server')
    const asBody: any = await asm.json()
    ok('authorization server 200', asm.status === 200, asm.status)
    ok('issuer', asBody.issuer === BASE, asBody.issuer)
    ok('authorization_endpoint', asBody.authorization_endpoint === `${BASE}/oauth/authorize`)
    ok('token_endpoint', asBody.token_endpoint === `${BASE}/oauth/token`)
    ok('registration_endpoint', asBody.registration_endpoint === `${BASE}/oauth/register`)
    ok('revocation_endpoint', asBody.revocation_endpoint === `${BASE}/oauth/revoke`)
    ok('S256 only', JSON.stringify(asBody.code_challenge_methods_supported) === JSON.stringify(['S256']))
    ok('public clients only', JSON.stringify(asBody.token_endpoint_auth_methods_supported) === JSON.stringify(['none']))
    ok('iss parameter supported', asBody.authorization_response_iss_parameter_supported === true)
    ok('CIMD supported', asBody.client_id_metadata_document_supported === true)

    const asmMcp = await call('/.well-known/oauth-authorization-server/mcp')
    ok('the path-suffixed AS document is the same', JSON.stringify(await asmMcp.json()) === JSON.stringify(asBody))

    const preflight = await call('/oauth/token', { method: 'OPTIONS' })
    ok('token endpoint answers preflight with 204', preflight.status === 204, preflight.status)
    ok('preflight allows any origin', preflight.headers.get('access-control-allow-origin') === '*')

    const supported: string[] = asBody.scopes_supported ?? []
    const wanted = opts.scopes?.length ? opts.scopes : supported
    const fullScope = wanted.join(' ')
    const readScope = wanted[0] ?? supported[0]

    // ── dynamic registration ──────────────────────────────────────────
    step('dynamic client registration')
    const reg = await call('/oauth/register', json({
      redirect_uris: [REDIRECT],
      client_name: 'handroll conformance',
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    }))
    const regBody: any = await reg.json()
    ok('registration 201', reg.status === 201, regBody)
    ok('client_id looks minted', /^dcr_[A-Za-z0-9_-]{24}$/.test(regBody.client_id || ''), regBody.client_id)
    ok('no client secret issued', regBody.client_secret === undefined)
    ok('redirect_uris echoed', JSON.stringify(regBody.redirect_uris) === JSON.stringify([REDIRECT]))
    ok('client_id_issued_at present', typeof regBody.client_id_issued_at === 'number')
    const clientId = regBody.client_id

    const badReg = await call('/oauth/register', json({ redirect_uris: ['https://evil.example/cb'] }))
    ok('off-allowlist redirect_uri refused', badReg.status === 400, badReg.status)
    ok('error is invalid_redirect_uri', (await badReg.json() as any).error === 'invalid_redirect_uri')

    // ── login ─────────────────────────────────────────────────────────
    step('login with password + TOTP')
    const loginPage = await call('/oauth/login')
    ok('login page 200', loginPage.status === 200, loginPage.status)
    const loginHtml = await loginPage.text()
    ok('login page sets no-store', (loginPage.headers.get('cache-control') || '').includes('no-store'))
    ok('login page denies framing', loginPage.headers.get('x-frame-options') === 'DENY')
    const loginCsrf = hiddenFields(loginHtml).csrf
    ok('login form carries a csrf token', Boolean(loginCsrf))

    const badLogin = await call('/oauth/login', form({
      username, password: 'wrong', code: totp.generate(), csrf: loginCsrf,
    }))
    ok('wrong password refused', badLogin.status === 401, badLogin.status)

    const login = await call('/oauth/login', form({
      username, password, code: totp.generate(), csrf: loginCsrf,
    }))
    ok('login redirects', login.status === 302, login.status)
    ok('session cookie set', jar.has(opts.sessionCookie ?? 'c4_auth'), [...jar.keys()])

    // ── authorize + consent ───────────────────────────────────────────
    step('authorize with PKCE, then consent')
    const verifier = randomBytes(32).toString('base64url')
    const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url')
    const state = randomBytes(8).toString('hex')
    const authorizeQuery = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT,
      scope: fullScope,
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      resource: RESOURCE,
    })

    const badScope = await call(`/oauth/authorize?${new URLSearchParams({ ...Object.fromEntries(authorizeQuery), scope: 'definitely:not:a:scope' })}`)
    ok('unknown scope redirects with an error', badScope.status === 302, badScope.status)
    ok('error is invalid_scope', new URL(badScope.headers.get('location')!).searchParams.get('error') === 'invalid_scope')

    const badRedirect = await call(`/oauth/authorize?${new URLSearchParams({ ...Object.fromEntries(authorizeQuery), redirect_uri: 'https://evil.example/cb' })}`)
    ok('bad redirect_uri renders HTML, never redirects', badRedirect.status === 400, badRedirect.status)

    const consent = await call(`/oauth/authorize?${authorizeQuery}`)
    ok('consent page 200', consent.status === 200, consent.status)
    const consentHtml = await consent.text()
    ok('consent names the client', consentHtml.includes('handroll conformance'))
    ok('consent lists every requested scope', wanted.every(s => consentHtml.includes(s)), wanted)
    const fields = hiddenFields(consentHtml)
    ok('consent form carries a csrf token', Boolean(fields.csrf))

    const approved = await call('/oauth/consent', form({ ...fields, decision: 'approve' }))
    ok('approve redirects', approved.status === 302, approved.status)
    const back = new URL(approved.headers.get('location')!)
    ok('redirect goes to the registered URI', `${back.origin}${back.pathname}` === REDIRECT, back.href)
    ok('state echoed', back.searchParams.get('state') === state)
    ok('iss echoed', back.searchParams.get('iss') === BASE)
    const code = back.searchParams.get('code')!
    ok('code issued', Boolean(code) && code.startsWith('c4ac_'))

    // ── token ─────────────────────────────────────────────────────────
    step('exchange the code')
    const tok = await call('/oauth/token', form({
      grant_type: 'authorization_code',
      client_id: clientId,
      code,
      redirect_uri: REDIRECT,
      code_verifier: verifier,
      resource: RESOURCE,
    }))
    const t1: any = await tok.json()
    ok('token 200', tok.status === 200, t1)
    ok('access_token prefixed', (t1.access_token || '').startsWith('c4at_'), t1.access_token?.slice(0, 8))
    ok('refresh_token prefixed', (t1.refresh_token || '').startsWith('c4rt_'))
    ok('token_type Bearer', t1.token_type === 'Bearer')
    ok('expires_in is an hour', t1.expires_in === 3600, t1.expires_in)
    ok('scope echoed', t1.scope === fullScope, t1.scope)
    ok('token response is no-store', (tok.headers.get('cache-control') || '').includes('no-store'))

    const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } })

    const who = await call('/oauth/whoami', { ...bearer(t1.access_token), noCookies: true })
    const whoBody: any = await who.json()
    ok('whoami 200 with the access token', who.status === 200, whoBody)
    ok('whoami names the user', whoBody.username === username, whoBody.username)
    ok('whoami names the client', whoBody.clientId === clientId)
    ok('whoami carries every granted scope', JSON.stringify(whoBody.scopes) === JSON.stringify(wanted))

    step('code replay')
    const replayCode = await call('/oauth/token', form({
      grant_type: 'authorization_code',
      client_id: clientId,
      code,
      redirect_uri: REDIRECT,
      code_verifier: verifier,
    }))
    ok('replayed code rejected', replayCode.status === 400, replayCode.status)
    ok('error is invalid_grant', (await replayCode.json() as any).error === 'invalid_grant')
    const afterReplay = await call('/oauth/whoami', { ...bearer(t1.access_token), noCookies: true })
    ok('code replay revoked the descendant access token', afterReplay.status === 401, afterReplay.status)

    // ── refresh rotation ──────────────────────────────────────────────
    step('refresh rotation and reuse detection')
    // The family above is burnt, so run a clean flow. Consent already exists,
    // which is itself worth proving: authorize should go straight to the code.
    const verifier2 = randomBytes(32).toString('base64url')
    const q2 = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT,
      scope: fullScope,
      state: 'second',
      code_challenge: createHash('sha256').update(verifier2, 'ascii').digest('base64url'),
      code_challenge_method: 'S256',
      resource: RESOURCE,
    })
    const straightThrough = await call(`/oauth/authorize?${q2}`)
    ok('remembered consent skips the consent screen', straightThrough.status === 302, straightThrough.status)
    const code2 = new URL(straightThrough.headers.get('location')!).searchParams.get('code')!

    const tok2 = await call('/oauth/token', form({
      grant_type: 'authorization_code', client_id: clientId, code: code2,
      redirect_uri: REDIRECT, code_verifier: verifier2,
    }))
    const t2: any = await tok2.json()
    ok('second exchange 200', tok2.status === 200, t2)

    const refreshed = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: clientId, refresh_token: t2.refresh_token,
    }))
    const t3: any = await refreshed.json()
    ok('refresh 200', refreshed.status === 200, t3)
    ok('new access token', t3.access_token && t3.access_token !== t2.access_token)
    ok('refresh token rotated', t3.refresh_token && t3.refresh_token !== t2.refresh_token)
    ok('scope preserved', t3.scope === fullScope)

    const rotatedWho = await call('/oauth/whoami', { ...bearer(t3.access_token), noCookies: true })
    ok('rotated access token works', rotatedWho.status === 200, rotatedWho.status)

    const reuse1 = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: clientId, refresh_token: t2.refresh_token,
    }))
    ok('the rotated-away refresh token fails', reuse1.status === 400, reuse1.status)
    ok('error is invalid_grant', (await reuse1.json() as any).error === 'invalid_grant')

    const burnt = await call('/oauth/whoami', { ...bearer(t3.access_token), noCookies: true })
    ok('reuse burnt the whole family', burnt.status === 401, burnt.status)
    const reuse2 = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: clientId, refresh_token: t2.refresh_token,
    }))
    ok('replaying it again still fails', reuse2.status === 400, reuse2.status)
    const reuse3 = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: clientId, refresh_token: t3.refresh_token,
    }))
    ok('the rotated-in refresh token died with the family', reuse3.status === 400, reuse3.status)

    // ── revocation ────────────────────────────────────────────────────
    step('revocation')
    const verifier3 = randomBytes(32).toString('base64url')
    const q3 = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT,
      scope: readScope,
      state: 'third',
      code_challenge: createHash('sha256').update(verifier3, 'ascii').digest('base64url'),
      code_challenge_method: 'S256',
    })
    const auth3 = await call(`/oauth/authorize?${q3}`)
    const code3 = new URL(auth3.headers.get('location')!).searchParams.get('code')!
    const tok3 = await call('/oauth/token', form({
      grant_type: 'authorization_code', client_id: clientId, code: code3,
      redirect_uri: REDIRECT, code_verifier: verifier3,
    }))
    const t4: any = await tok3.json()
    ok('read-only exchange 200', tok3.status === 200, t4)
    ok('scope narrowed to read', t4.scope === readScope, t4.scope)

    const revoked = await call('/oauth/revoke', form({ token: t4.access_token, token_type_hint: 'access_token' }))
    ok('revoke 200', revoked.status === 200, revoked.status)
    const afterRevoke = await call('/oauth/whoami', { ...bearer(t4.access_token), noCookies: true })
    ok('revoked access token is dead', afterRevoke.status === 401, afterRevoke.status)
    const revokeUnknown = await call('/oauth/revoke', form({ token: 'c4at_nonexistent' }))
    ok('revoking an unknown token is still 200', revokeUnknown.status === 200, revokeUnknown.status)

    // ── PKCE ──────────────────────────────────────────────────────────
    step('PKCE')
    const verifier4 = randomBytes(32).toString('base64url')
    const q4 = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT,
      scope: readScope,
      state: 'fourth',
      code_challenge: createHash('sha256').update(verifier4, 'ascii').digest('base64url'),
      code_challenge_method: 'S256',
    })
    const auth4 = await call(`/oauth/authorize?${q4}`)
    const code4 = new URL(auth4.headers.get('location')!).searchParams.get('code')!
    const wrongVerifier = await call('/oauth/token', form({
      grant_type: 'authorization_code', client_id: clientId, code: code4,
      redirect_uri: REDIRECT, code_verifier: randomBytes(32).toString('base64url'),
    }))
    ok('wrong code_verifier rejected', wrongVerifier.status === 400, wrongVerifier.status)
    ok('error is invalid_grant', (await wrongVerifier.json() as any).error === 'invalid_grant')
    // The code is consumed before it is checked, on purpose: whoever presented
    // it without the verifier does not get a second guess, and neither does
    // anyone else holding a copy.
    const retryRight = await call('/oauth/token', form({
      grant_type: 'authorization_code', client_id: clientId, code: code4,
      redirect_uri: REDIRECT, code_verifier: verifier4,
    }))
    ok('a failed exchange burns the code for everyone', retryRight.status === 400, retryRight.status)

    const wrongRedirect = await call('/oauth/token', form({
      grant_type: 'authorization_code', client_id: clientId, code: 'c4ac_nope',
      redirect_uri: REDIRECT, code_verifier: verifier4,
    }))
    ok('unknown code rejected', wrongRedirect.status === 400, wrongRedirect.status)
    const noGrant = await call('/oauth/token', form({ client_id: clientId }))
    ok('missing grant_type is invalid_request', noGrant.status === 400
      && (await noGrant.json() as any).error === 'invalid_request', noGrant.status)

    // ── bearer failures ───────────────────────────────────────────────
    step('bearer rejection')
    const bogus = await call('/oauth/whoami', { ...bearer('c4at_definitely-not-a-token'), noCookies: true })
    ok('bogus bearer 401', bogus.status === 401, bogus.status)
    const challengeHeader = bogus.headers.get('www-authenticate') || ''
    ok('WWW-Authenticate present', challengeHeader.startsWith('Bearer '), challengeHeader)
    ok('challenge points at the resource metadata',
      challengeHeader.includes(`resource_metadata="${BASE}/.well-known/oauth-protected-resource"`), challengeHeader)
    ok('challenge says invalid_token', challengeHeader.includes('error="invalid_token"'), challengeHeader)

    const noAuth = await call('/oauth/whoami', { noCookies: true })
    ok('missing bearer 401 with a discovery pointer', noAuth.status === 401
      && (noAuth.headers.get('www-authenticate') || '').includes('resource_metadata'), noAuth.status)

    // The resource itself, not just the sample route: this is the 401 an MCP
    // client hits first, and the only thing that starts its discovery.
    const unauth = await fetch(RESOURCE, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
      redirect: 'manual',
    })
    ok('the protected resource challenges an unauthenticated call',
      unauth.status === 401 && (unauth.headers.get('www-authenticate') || '').includes('resource_metadata'),
      { status: unauth.status, challenge: unauth.headers.get('www-authenticate') })

    // ── continue with google ──────────────────────────────────────────
    // Only when the caller says where Google lives; an app without the
    // provider configured answers 404 here, which is also correct.
    if (opts.googleBase) {
      step('continue with Google')
      const googleBase = opts.googleBase.replace(/\/+$/, '')
      const fresh = await call('/oauth/login', { noCookies: true })
      const freshHtml = await fresh.text()
      ok('login page offers "Continue with Google"', freshHtml.includes('Continue with Google'))
      ok('the button points at the start route', freshHtml.includes('href="/oauth/login/google"'))

      const start = await call('/oauth/login/google')
      ok('start redirects', start.status === 302, start.status)
      const setCookie = ((start.headers as any).getSetCookie?.() ?? []).find((c: string) => /_google_flow=/.test(c))
      ok('flow cookie set', Boolean(setCookie))
      ok('flow cookie is HttpOnly', /HttpOnly/i.test(setCookie ?? ''), setCookie)
      ok('flow cookie is SameSite=Lax', /SameSite=Lax/i.test(setCookie ?? ''), setCookie)
      ok('flow cookie is scoped to the flow path', /Path=\/oauth\/login\/google/i.test(setCookie ?? ''), setCookie)
      ok('flow cookie is sealed, not readable', /_google_flow=v1\./.test(setCookie ?? ''))

      const sent = new URL(start.headers.get('location')!)
      ok('redirect goes to the configured Google', sent.origin === new URL(googleBase).origin, sent.origin)
      ok('scope is openid email profile', sent.searchParams.get('scope') === 'openid email profile')
      ok('code_challenge_method=S256', sent.searchParams.get('code_challenge_method') === 'S256')
      ok('code_challenge is a 43-char base64url digest',
        /^[A-Za-z0-9_-]{43}$/.test(sent.searchParams.get('code_challenge') ?? ''), sent.searchParams.get('code_challenge'))
      ok('state present', (sent.searchParams.get('state') ?? '').length >= 16)
      ok('nonce present', (sent.searchParams.get('nonce') ?? '').length >= 16)
    }

    // ── logout ────────────────────────────────────────────────────────
    step('logout')
    const out2 = await call('/oauth/logout', { method: 'POST' })
    ok('logout 200', out2.status === 200, out2.status)
    const afterLogout = await call(`/oauth/authorize?${q3}`)
    ok('authorize now asks for a login', afterLogout.status === 200
      && (await afterLogout.text()).includes('Sign in'), afterLogout.status)
  }

  let failure: Error | null = null
  try {
    await runChecks()
  }
  catch (err: any) {
    failure = err
  }
  finally {
    if (created) {
      try {
        cli(['user', 'delete', username])
        log(`\ncleaned up ${username}`)
      }
      catch (err: any) {
        log(`could not delete ${username}: ${err?.message ?? err}`)
      }
    }
  }

  if (failure) {
    log(`\nCONFORMANCE FAILED after ${checks} checks: ${failure.message}`)
    return { checks, passed: false, failure: failure.message }
  }
  log(`\nCONFORMANCE PASSED — ${checks} checks`)
  return { checks, passed: true }
}
