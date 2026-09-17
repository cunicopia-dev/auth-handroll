/**
 * The acceptance test, as a library.
 *
 * It drives a real running server the way ChatGPT does: discovery in both
 * well-known spellings, dynamic registration, login with a TOTP code, consent,
 * code exchange, refresh rotation, reuse detection, revocation, PKCE failures,
 * the bearer rejection shape, and the 401 challenge on the protected resource.
 *
 * Then, when the server advertises `openid`, it does the whole thing again as
 * an OpenID Connect relying party — with `openid-client` holding the client
 * end, so the id_token is validated by a library that has never seen this
 * codebase rather than by assertions written next to the code that signs it.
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
  /**
   * Run the OpenID Connect section. Undefined means "yes if discovery says the
   * server is an OP", which is the useful default: an OAuth-only deployment
   * should not fail a check for a thing it never claimed to be.
   */
  oidc?: boolean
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
  // The path-suffixed spelling of each discovery document: the resource's own
  // path, or '/mcp' when the resource is not under the issuer at all. Clients
  // disagree about whether the path belongs in the well-known URL, so both
  // spellings have to answer.
  const resourceSuffix = RESOURCE.startsWith(`${BASE}/`) ? RESOURCE.slice(BASE.length) : '/mcp'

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

    // A TOTP step is single use — that is the replay guard — so two successful
    // logins inside the same 30 seconds is one login and one refusal. Every
    // check below that signs in again goes through here, which waits for the
    // next step rather than pretending the second attempt failed for a reason.
    let lastStep = -1
    async function freshTotp(): Promise<string> {
      for (;;) {
        const step = Math.floor(Date.now() / 30_000)
        if (step !== lastStep) {
          lastStep = step
          return totp.generate()
        }
        await new Promise(r => setTimeout(r, (step + 1) * 30_000 - Date.now() + 250))
      }
    }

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
    // Both optional in RFC 9728, and optional in handroll's config — but a
    // document carrying one and not the other is an oversight, not a choice.
    ok('policy + tos URIs agree with each other',
      Boolean(prmBody.resource_policy_uri) === Boolean(prmBody.resource_tos_uri),
      { policy: prmBody.resource_policy_uri, tos: prmBody.resource_tos_uri })

    const prmSuffixed = await call(`/.well-known/oauth-protected-resource${resourceSuffix}`)
    ok(`${resourceSuffix} spelling is the same document`, JSON.stringify(await prmSuffixed.json()) === JSON.stringify(prmBody))

    const asm = await call('/.well-known/oauth-authorization-server')
    const asBody: any = await asm.json()
    ok('authorization server 200', asm.status === 200, asm.status)
    ok('issuer', asBody.issuer === BASE, asBody.issuer)
    ok('authorization_endpoint', asBody.authorization_endpoint === `${BASE}/oauth/authorize`)
    ok('token_endpoint', asBody.token_endpoint === `${BASE}/oauth/token`)
    ok('registration_endpoint', asBody.registration_endpoint === `${BASE}/oauth/register`)
    ok('revocation_endpoint', asBody.revocation_endpoint === `${BASE}/oauth/revoke`)
    ok('S256 only', JSON.stringify(asBody.code_challenge_methods_supported) === JSON.stringify(['S256']))
    ok('token endpoint auth methods are public plus the two secret ones',
      JSON.stringify(asBody.token_endpoint_auth_methods_supported)
      === JSON.stringify(['none', 'client_secret_basic', 'client_secret_post']),
      asBody.token_endpoint_auth_methods_supported)
    ok('iss parameter supported', asBody.authorization_response_iss_parameter_supported === true)
    ok('CIMD supported', asBody.client_id_metadata_document_supported === true)

    const asmMcp = await call(`/.well-known/oauth-authorization-server${resourceSuffix}`)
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
      username, password, code: await freshTotp(), csrf: loginCsrf,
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

    // ── OpenID Connect ────────────────────────────────────────────────
    // Everything above proves the server is an OAuth 2.1 authorization server.
    // Everything below proves it is an OpenID Provider, and it proves it with
    // openid-client driving as a real relying party rather than with hand-
    // rolled assertions: a library that accepts the id_token is worth more
    // than a test that agrees with the code that produced it.
    const openidAdvertised = Array.isArray(asBody.scopes_supported) && asBody.scopes_supported.includes('openid')
    if (opts.oidc === true || (opts.oidc !== false && openidAdvertised)) {
      await oidcChecks({ freshTotp, wanted, asMetadata: asBody, publicClientId: clientId })
    }
  }

  interface OidcContext {
    freshTotp: () => Promise<string>
    wanted: string[]
    /** The RFC 8414 document, so the two discovery documents can be compared. */
    asMetadata: any
    /** The public client the OAuth section registered. */
    publicClientId: string
  }

  async function oidcChecks(ctx: OidcContext): Promise<void> {
    let oidc: typeof import('openid-client')
    try {
      oidc = await import('openid-client')
    }
    catch {
      throw new Error('the --oidc section needs openid-client installed (npm i -D openid-client)')
    }
    const { createRemoteJWKSet, decodeProtectedHeader, jwtVerify } = await import('jose')

    const RP_REDIRECT = 'http://127.0.0.1:9/rp'
    const RP_LOGOUT = 'http://127.0.0.1:9/bye'
    const resourceScope = ctx.wanted.filter(s => !['openid', 'email', 'profile'].includes(s))[0]
    const fullScope = ['openid', 'email', 'profile', resourceScope].filter(Boolean).join(' ')
    /** The CLI is only reachable when the caller gave us database access. */
    const canAdmin = throwaway || Boolean(opts.dbUrl)
    const asBody = ctx.asMetadata
    const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`

    // ── discovery ─────────────────────────────────────────────────────
    step('OpenID Provider metadata')
    const disco = await call('/.well-known/openid-configuration')
    const op: any = await disco.json()
    ok('openid-configuration 200', disco.status === 200, disco.status)
    ok('issuer matches', op.issuer === BASE, op.issuer)
    ok('authorization_endpoint', op.authorization_endpoint === `${BASE}/oauth/authorize`)
    ok('token_endpoint', op.token_endpoint === `${BASE}/oauth/token`)
    ok('userinfo_endpoint', op.userinfo_endpoint === `${BASE}/oauth/userinfo`)
    ok('jwks_uri', op.jwks_uri === `${BASE}/oauth/jwks.json`, op.jwks_uri)
    ok('registration_endpoint', op.registration_endpoint === `${BASE}/oauth/register`)
    ok('revocation_endpoint', op.revocation_endpoint === `${BASE}/oauth/revoke`)
    ok('end_session_endpoint', op.end_session_endpoint === `${BASE}/oauth/end_session`)
    ok('code only', JSON.stringify(op.response_types_supported) === JSON.stringify(['code']))
    ok('query response mode only', JSON.stringify(op.response_modes_supported) === JSON.stringify(['query']))
    ok('public subjects', JSON.stringify(op.subject_types_supported) === JSON.stringify(['public']))
    ok('ES256 id_tokens', JSON.stringify(op.id_token_signing_alg_values_supported) === JSON.stringify(['ES256']))
    ok('the OIDC scopes are advertised',
      ['openid', 'email', 'profile'].every(s => op.scopes_supported?.includes(s)), op.scopes_supported)
    ok('the resource scopes are still advertised',
      !resourceScope || op.scopes_supported.includes(resourceScope), op.scopes_supported)
    for (const claim of ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'at_hash', 'sid', 'email', 'email_verified', 'name', 'preferred_username', 'updated_at']) {
      ok(`claims_supported names ${claim}`, op.claims_supported?.includes(claim), op.claims_supported)
    }
    ok('prompt values advertised',
      JSON.stringify(op.prompt_values_supported) === JSON.stringify(['none', 'login', 'consent']), op.prompt_values_supported)
    ok('request and claims parameters are honestly refused',
      op.claims_parameter_supported === false && op.request_parameter_supported === false)
    ok('iss echoed on the redirect', op.authorization_response_iss_parameter_supported === true)
    ok('CIMD still supported', op.client_id_metadata_document_supported === true)

    const opMcp = await call(`/.well-known/openid-configuration${resourceSuffix}`)
    ok('the path-suffixed OP document is the same', JSON.stringify(await opMcp.json()) === JSON.stringify(op))

    // The two discovery documents describe one server; a client that read the
    // OAuth one must not be missing an endpoint the OIDC one has.
    ok('the OAuth document agrees about jwks_uri', asBody.jwks_uri === op.jwks_uri, asBody.jwks_uri)
    ok('the OAuth document agrees about userinfo_endpoint', asBody.userinfo_endpoint === op.userinfo_endpoint)
    ok('the OAuth document agrees about end_session_endpoint', asBody.end_session_endpoint === op.end_session_endpoint)
    ok('the two documents advertise the same scopes',
      JSON.stringify(asBody.scopes_supported) === JSON.stringify(op.scopes_supported))
    ok('the two documents advertise the same auth methods',
      JSON.stringify(asBody.token_endpoint_auth_methods_supported) === JSON.stringify(op.token_endpoint_auth_methods_supported))

    // ── jwks ──────────────────────────────────────────────────────────
    step('signing keys')
    const jwksRes = await call('/oauth/jwks.json')
    const jwksBody: any = await jwksRes.json()
    ok('jwks 200', jwksRes.status === 200, jwksRes.status)
    ok('jwks is cacheable', (jwksRes.headers.get('cache-control') || '').includes('max-age=300'))
    ok('jwks has at least one key', Array.isArray(jwksBody.keys) && jwksBody.keys.length >= 1, jwksBody)
    const firstKey = jwksBody.keys[0]
    ok('the key is an ES256 signing key', firstKey.kty === 'EC' && firstKey.crv === 'P-256'
      && firstKey.alg === 'ES256' && firstKey.use === 'sig', firstKey)
    ok('the key has a kid', typeof firstKey.kid === 'string' && firstKey.kid.length > 0)
    ok('no private member is ever published',
      jwksBody.keys.every((k: any) => !('d' in k)), Object.keys(firstKey))

    if (canAdmin) {
      const listed = JSON.parse(cli(['keys', 'list', '--json']))
      ok('exactly one key is current', listed.filter((k: any) => k.is_current).length === 1,
        listed.map((k: any) => ({ kid: k.kid, current: k.is_current })))
      ok('every published key is listed',
        jwksBody.keys.every((k: any) => listed.some((r: any) => r.kid === k.kid)))
    }

    // ── a real relying party ──────────────────────────────────────────
    step('register a confidential relying party')
    const rpReg = await call('/oauth/register', json({
      client_name: 'handroll conformance RP',
      redirect_uris: [RP_REDIRECT],
      post_logout_redirect_uris: [RP_LOGOUT],
      token_endpoint_auth_method: 'client_secret_basic',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    }))
    const rp: any = await rpReg.json()
    ok('registration 201', rpReg.status === 201, rp)
    ok('a client secret is issued', typeof rp.client_secret === 'string' && rp.client_secret.startsWith('c4cs_'),
      rp.client_secret ? `${String(rp.client_secret).slice(0, 5)}…` : rp.client_secret)
    ok('the secret does not expire', rp.client_secret_expires_at === 0, rp.client_secret_expires_at)
    ok('the auth method is echoed', rp.token_endpoint_auth_method === 'client_secret_basic')
    ok('post_logout_redirect_uris echoed',
      JSON.stringify(rp.post_logout_redirect_uris) === JSON.stringify([RP_LOGOUT]), rp.post_logout_redirect_uris)
    const rpId: string = rp.client_id
    const rpSecret: string = rp.client_secret

    const badLogout = await call('/oauth/register', json({
      redirect_uris: [RP_REDIRECT],
      post_logout_redirect_uris: ['https://evil.example/bye'],
    }))
    ok('an off-allowlist post_logout_redirect_uri is refused', badLogout.status === 400, badLogout.status)

    // openid-client does the whole protocol from here: it validates the
    // signature against the JWKS, the issuer, the audience, the expiry, the
    // nonce and at_hash. Every claim assertion below runs on a token a real
    // library already agreed to accept.
    const config = await oidc.discovery(
      new URL(BASE),
      rpId,
      { client_secret: rpSecret },
      oidc.ClientSecretBasic(rpSecret),
      { execute: [oidc.allowInsecureRequests] },
    )
    ok('openid-client completed discovery', config.serverMetadata().issuer === BASE)

    /**
     * Walk an authorization request the way a browser would: login page,
     * consent page, redirect. Returns where it ended up and what it had to
     * show the human on the way.
     */
    async function drive(url: string, { approve = true } = {}): Promise<{
      location: string | null
      status: number
      body: string
      sawLogin: boolean
      sawConsent: boolean
    }> {
      let res = await call(url)
      let sawLogin = false
      let sawConsent = false
      for (let i = 0; i < 6; i++) {
        if (res.status === 302) {
          const loc = res.headers.get('location') ?? ''
          if (loc.startsWith('/')) {
            res = await call(loc)
            continue
          }
          return { location: loc, status: 302, body: '', sawLogin, sawConsent }
        }
        const body = res.status === 200 ? await res.text() : ''
        if (res.status === 200 && /name="password"/.test(body)) {
          sawLogin = true
          const f = hiddenFields(body)
          res = await call('/oauth/login', form({
            ...f, username, password, code: await ctx.freshTotp(),
          }))
          continue
        }
        if (res.status === 200 && /action="\/oauth\/consent"/.test(body)) {
          sawConsent = true
          if (!approve) return { location: null, status: 200, body, sawLogin, sawConsent }
          const f = hiddenFields(body)
          res = await call('/oauth/consent', form({ ...f, decision: 'approve' }))
          continue
        }
        return { location: null, status: res.status, body, sawLogin, sawConsent }
      }
      throw new Error('the authorization request never settled')
    }

    /** One complete relying-party sign-in, library-validated. */
    async function signIn(params: Record<string, string> = {}, driveOpts = {}) {
      const codeVerifier = oidc.randomPKCECodeVerifier()
      const codeChallenge = await oidc.calculatePKCECodeChallenge(codeVerifier)
      const state = oidc.randomState()
      const nonce = oidc.randomNonce()
      const url = oidc.buildAuthorizationUrl(config, {
        redirect_uri: RP_REDIRECT,
        scope: fullScope,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        state,
        nonce,
        ...params,
      })
      const walked = await drive(url.href, driveOpts)
      return { walked, codeVerifier, state, nonce, url }
    }

    async function exchange(walked: { location: string | null }, codeVerifier: string, state: string, nonce: string) {
      return oidc.authorizationCodeGrant(config, new URL(walked.location!), {
        pkceCodeVerifier: codeVerifier,
        expectedState: state,
        expectedNonce: nonce,
        idTokenExpected: true,
      })
    }

    /**
     * The same exchange without the library, for the two cases where the
     * library would be in the way: a grant with no `openid` in it (nothing to
     * validate) and the one straight after a key rotation (openid-client
     * rightly caches the JWKS, and the point of that check is the *published*
     * key set, freshly read).
     */
    async function rawExchange(walked: { location: string | null }, codeVerifier: string): Promise<any> {
      const code = new URL(walked.location!).searchParams.get('code')!
      const res = await call('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'authorization': basic(rpId, rpSecret),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: RP_REDIRECT,
          code_verifier: codeVerifier,
        }).toString(),
      })
      return { status: res.status, body: await res.json() as any }
    }

    // The id_token can only carry an email and a name if the account has
    // them; set them so "the claim is present when the scope is granted" is
    // testing the scope and not the fixture.
    let expectEmail = ''
    let expectName = ''
    if (canAdmin) {
      expectEmail = `${username}@handroll.test`
      expectName = 'Conformance Subject'
      cli(['user', 'set-email', username, expectEmail])
      cli(['user', 'set-name', username, expectName])
    }

    // ── the flow ──────────────────────────────────────────────────────
    step('authorization code flow as an OIDC relying party')
    const first = await signIn()
    ok('the login page was shown', first.walked.sawLogin)
    ok('the consent screen was shown', first.walked.sawConsent)
    ok('it came back to the registered redirect_uri',
      (first.walked.location ?? '').startsWith(RP_REDIRECT), first.walked.location)

    const authorizeUrl = first.url
    ok('the authorization URL carried PKCE', authorizeUrl.searchParams.get('code_challenge_method') === 'S256')
    ok('the authorization URL carried a nonce', Boolean(authorizeUrl.searchParams.get('nonce')))

    const tokens = await exchange(first.walked, first.codeVerifier, first.state, first.nonce)
    ok('openid-client accepted the token response and the id_token', Boolean(tokens.id_token))
    ok('an access token came with it', Boolean(tokens.access_token))
    ok('a refresh token came with it', Boolean(tokens.refresh_token))
    ok('scope echoed', tokens.scope === fullScope, tokens.scope)

    const claims: any = tokens.claims()
    ok('sub is present and is not the username', Boolean(claims.sub) && claims.sub !== username, claims.sub)
    ok('iss is us', claims.iss === BASE)
    ok('aud is the relying party', claims.aud === rpId, claims.aud)
    ok('the id_token expires in an hour', claims.exp - claims.iat === 3600, claims.exp - claims.iat)
    ok('auth_time is a sane recent second',
      typeof claims.auth_time === 'number'
      && claims.auth_time <= claims.iat
      && claims.iat - claims.auth_time < 600, { auth_time: claims.auth_time, iat: claims.iat })
    ok('sid names the browser session', typeof claims.sid === 'string' && claims.sid.length > 0, claims.sid)
    ok('at_hash is 22 base64url characters', /^[A-Za-z0-9_-]{22}$/.test(claims.at_hash ?? ''), claims.at_hash)
    ok('preferred_username is the account', claims.preferred_username === username, claims.preferred_username)
    if (canAdmin) {
      ok('email is claimed when the email scope was granted', claims.email === expectEmail, claims.email)
      ok('an operator-set address is never claimed as verified', claims.email_verified === false, claims.email_verified)
      ok('name is claimed when the profile scope was granted', claims.name === expectName, claims.name)
    }
    ok('updated_at is a unix second', typeof claims.updated_at === 'number' && claims.updated_at > 0, claims.updated_at)

    const header: any = decodeProtectedHeader(tokens.id_token!)
    ok('the id_token names its key', typeof header.kid === 'string' && header.kid.length > 0, header)
    ok('the id_token is ES256', header.alg === 'ES256', header.alg)
    ok('the kid is one the jwks publishes', jwksBody.keys.some((k: any) => k.kid === header.kid), header.kid)
    const firstIdToken = tokens.id_token!
    const firstSub = claims.sub

    // ── userinfo ──────────────────────────────────────────────────────
    step('userinfo')
    const info: any = await oidc.fetchUserInfo(config, tokens.access_token, firstSub)
    ok('userinfo agrees about sub', info.sub === firstSub, info.sub)
    ok('userinfo agrees about preferred_username', info.preferred_username === claims.preferred_username)
    if (canAdmin) {
      ok('userinfo agrees about email', info.email === claims.email, info.email)
      ok('userinfo agrees about name', info.name === claims.name)
    }

    const rawInfo = await call('/oauth/userinfo', { headers: { authorization: `Bearer ${tokens.access_token}` }, noCookies: true })
    ok('userinfo is no-store', (rawInfo.headers.get('cache-control') || '').includes('no-store'))
    ok('userinfo allows any origin', rawInfo.headers.get('access-control-allow-origin') === '*')

    // An access token without `openid` has no business reading a person.
    if (resourceScope) {
      const ro = await signIn({ scope: resourceScope })
      const roTok = await rawExchange(ro.walked, ro.codeVerifier)
      ok('a grant without openid gets no id_token', roTok.status === 200 && roTok.body.id_token === undefined, roTok.body.id_token)
      const noOpenid = await call('/oauth/userinfo', {
        headers: { authorization: `Bearer ${roTok.body.access_token}` },
        noCookies: true,
      })
      ok('userinfo refuses a token that was never an OIDC token', noOpenid.status === 403, noOpenid.status)
      ok('and the challenge says insufficient_scope',
        (noOpenid.headers.get('www-authenticate') || '').includes('insufficient_scope'), noOpenid.headers.get('www-authenticate'))
    }

    // ── refresh ───────────────────────────────────────────────────────
    step('refresh mints a fresh id_token')
    const refreshed: any = await oidc.refreshTokenGrant(config, tokens.refresh_token!)
    ok('refresh returned an id_token', Boolean(refreshed.id_token))
    ok('it is a different id_token', refreshed.id_token !== firstIdToken)
    const rClaims: any = refreshed.claims()
    ok('same subject', rClaims.sub === firstSub)
    ok('same session', rClaims.sid === claims.sid, { before: claims.sid, after: rClaims.sid })
    ok('same authentication instant', rClaims.auth_time === claims.auth_time)
    ok('no nonce on a refresh — there was no authorization request to carry one', rClaims.nonce === undefined, rClaims.nonce)
    ok('at_hash binds the new access token, not the old one', rClaims.at_hash !== claims.at_hash)

    // ── scope discipline ──────────────────────────────────────────────
    step('claims follow the scopes, not the account')
    const bare = await signIn({ scope: 'openid' })
    const bareTokens = await exchange(bare.walked, bare.codeVerifier, bare.state, bare.nonce)
    const bareClaims: any = bareTokens.claims()
    ok('sub is stable across sign-ins', bareClaims.sub === firstSub, { first: firstSub, second: bareClaims.sub })
    ok('no email without the email scope', bareClaims.email === undefined, bareClaims.email)
    ok('no email_verified without the email scope', bareClaims.email_verified === undefined)
    ok('no name without the profile scope', bareClaims.name === undefined, bareClaims.name)
    ok('no preferred_username without the profile scope', bareClaims.preferred_username === undefined)
    const bareInfo: any = await oidc.fetchUserInfo(config, bareTokens.access_token, firstSub)
    ok('userinfo is just as narrow', bareInfo.email === undefined && bareInfo.preferred_username === undefined, bareInfo)

    // ── prompt ────────────────────────────────────────────────────────
    step('prompt and max_age')
    const silent = await call(oidc.buildAuthorizationUrl(config, {
      redirect_uri: RP_REDIRECT,
      scope: 'openid',
      code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
      code_challenge_method: 'S256',
      state: 'silent',
      prompt: 'none',
    }).href)
    ok('prompt=none with a session and consent goes straight through', silent.status === 302, silent.status)
    ok('and it carries a code', Boolean(new URL(silent.headers.get('location')!).searchParams.get('code')))

    const reconsent = await signIn({ prompt: 'consent' }, { approve: false })
    ok('prompt=consent asks again even though consent is remembered', reconsent.walked.sawConsent)
    ok('and does not ask for a password again', !reconsent.walked.sawLogin)

    const relogin = await signIn({ prompt: 'login' }, { approve: false })
    ok('prompt=login asks for a password even with a live session', relogin.walked.sawLogin)

    // Two seconds later, a one-second session is not a session.
    await new Promise(r => setTimeout(r, 2000))
    const stale = await signIn({ max_age: '1' }, { approve: false })
    ok('max_age=1 forces a fresh login', stale.walked.sawLogin)

    // Signed out, prompt=none is the silent check that says "send them to log in".
    await call('/oauth/logout', { method: 'POST' })
    const silentOut = await call(oidc.buildAuthorizationUrl(config, {
      redirect_uri: RP_REDIRECT,
      scope: 'openid',
      code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
      code_challenge_method: 'S256',
      state: 'silent-out',
      prompt: 'none',
    }).href)
    ok('prompt=none without a session redirects rather than rendering', silentOut.status === 302, silentOut.status)
    const silentErr = new URL(silentOut.headers.get('location')!)
    ok('the error is login_required', silentErr.searchParams.get('error') === 'login_required', silentErr.search)
    ok('it goes to the registered redirect_uri', silentErr.href.startsWith(RP_REDIRECT), silentErr.href)
    ok('state is echoed on the error', silentErr.searchParams.get('state') === 'silent-out')

    const badMode = await call(oidc.buildAuthorizationUrl(config, {
      redirect_uri: RP_REDIRECT,
      scope: 'openid',
      code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
      code_challenge_method: 'S256',
      state: 'mode',
      response_mode: 'fragment',
    }).href)
    ok('an unsupported response_mode is an error redirect', badMode.status === 302
      && new URL(badMode.headers.get('location')!).searchParams.get('error') === 'invalid_request', badMode.status)

    // ── logout ────────────────────────────────────────────────────────
    step('RP-initiated logout')
    const again = await signIn()
    const againTokens = await exchange(again.walked, again.codeVerifier, again.state, again.nonce)
    ok('signed back in', Boolean(againTokens.id_token))

    const endUrl = oidc.buildEndSessionUrl(config, {
      id_token_hint: againTokens.id_token!,
      post_logout_redirect_uri: RP_LOGOUT,
      state: 'bye-now',
    })
    const ended = await call(endUrl.href)
    ok('end_session redirects to the registered logout URI', ended.status === 302, ended.status)
    const endedAt = new URL(ended.headers.get('location')!)
    ok('it is the registered URI exactly', `${endedAt.origin}${endedAt.pathname}` === RP_LOGOUT, endedAt.href)
    ok('state is echoed', endedAt.searchParams.get('state') === 'bye-now')

    const afterLogout = await call(`/oauth/authorize?${new URLSearchParams({
      response_type: 'code', client_id: rpId, redirect_uri: RP_REDIRECT, scope: 'openid',
      state: 'after', code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
      code_challenge_method: 'S256',
    })}`)
    ok('the browser session is gone', afterLogout.status === 200
      && (await afterLogout.text()).includes('Sign in'), afterLogout.status)

    // An unregistered target is never followed, whatever the hint says.
    const forged = await call(`/oauth/end_session?${new URLSearchParams({
      id_token_hint: againTokens.id_token!,
      post_logout_redirect_uri: 'https://evil.example/bye',
    })}`)
    ok('an unregistered post_logout_redirect_uri renders instead of redirecting', forged.status === 200, forged.status)
    ok('and the page says so', (await forged.text()).includes('Signed out'))

    const noHint = await call('/oauth/end_session')
    ok('end_session with no hint at all still signs you out and renders', noHint.status === 200, noHint.status)

    // ── client authentication ─────────────────────────────────────────
    step('confidential client authentication')

    const wrongSecret = await call('/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'authorization': basic(rpId, 'c4cs_not-the-secret'),
      },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'c4rt_whatever' }).toString(),
    })
    ok('a wrong client secret is 401', wrongSecret.status === 401, wrongSecret.status)
    ok('the error is invalid_client', (await wrongSecret.json() as any).error === 'invalid_client')
    ok('and it says which scheme to use',
      (wrongSecret.headers.get('www-authenticate') || '').startsWith('Basic realm='), wrongSecret.headers.get('www-authenticate'))

    const noSecret = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: rpId, refresh_token: 'c4rt_whatever',
    }))
    ok('a confidential client that presents nothing is refused', noSecret.status === 401, noSecret.status)
    ok('the error is invalid_client', (await noSecret.json() as any).error === 'invalid_client')

    const wrongMethod = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: rpId, client_secret: rpSecret, refresh_token: 'c4rt_whatever',
    }))
    ok('the right secret by the wrong method is refused', wrongMethod.status === 401, wrongMethod.status)

    // The public client from the OAuth section above, turning up with a secret
    // it was never issued.
    const publicWithSecret = await call('/oauth/token', form({
      grant_type: 'refresh_token', client_id: ctx.publicClientId, client_secret: 'c4cs_invented', refresh_token: 'c4rt_whatever',
    }))
    ok('a public client presenting a secret is refused',
      publicWithSecret.status === 401 || publicWithSecret.status === 400, publicWithSecret.status)
    ok('the error is invalid_client', (await publicWithSecret.json() as any).error === 'invalid_client')

    const goodAuth = await call('/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'authorization': basic(rpId, rpSecret),
      },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'c4rt_definitely-not-a-token' }).toString(),
    })
    ok('the right secret gets past authentication and fails on the grant instead',
      goodAuth.status === 400 && (await goodAuth.json() as any).error === 'invalid_grant', goodAuth.status)

    // ── key rotation ──────────────────────────────────────────────────
    if (canAdmin) {
      step('key rotation')
      const beforeKid = header.kid
      cli(['keys', 'rotate'])

      const rotatedJwks: any = await (await call('/oauth/jwks.json')).json()
      ok('the jwks publishes both keys', rotatedJwks.keys.length >= 2, rotatedJwks.keys.length)
      ok('the old key is still published', rotatedJwks.keys.some((k: any) => k.kid === beforeKid))

      const listed = JSON.parse(cli(['keys', 'list', '--json']))
      ok('exactly one key is current after a rotation', listed.filter((k: any) => k.is_current).length === 1)
      const newKid = listed.find((k: any) => k.is_current).kid
      ok('the current key is a new one', newKid !== beforeKid, { before: beforeKid, after: newKid })

      const post = await signIn({ scope: 'openid' })
      const postTok = await rawExchange(post.walked, post.codeVerifier)
      ok('a token minted after the rotation still comes back', postTok.status === 200, postTok.body)
      const postHeader: any = decodeProtectedHeader(postTok.body.id_token)
      ok('a token minted after the rotation uses the new key', postHeader.kid === newKid, postHeader.kid)

      // A fresh key set, because the point is that a client which re-fetches
      // the JWKS can still verify what it was holding before the rotation.
      const remote = createRemoteJWKSet(new URL(`${BASE}/oauth/jwks.json`))
      const newOk = await jwtVerify(postTok.body.id_token, remote, { issuer: BASE, audience: rpId })
        .then(() => true).catch((e: any) => String(e?.message ?? e))
      ok('the new id_token verifies against the published keys', newOk === true, newOk)
      const oldOk = await jwtVerify(firstIdToken, remote, { issuer: BASE, audience: rpId })
        .then(() => true).catch((e: any) => String(e?.message ?? e))
      ok('an id_token from before the rotation still verifies', oldOk === true, oldOk)
    }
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
