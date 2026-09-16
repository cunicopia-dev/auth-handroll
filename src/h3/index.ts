/**
 * Every route the authorization server answers, as plain h3 event handlers.
 *
 * Each factory takes the runtime built by `createAuth()` and returns an
 * `EventHandler`, so a Nuxt/Nitro route file is one line:
 *
 *   export default auth.handlers.token
 *
 * Nothing here uses a Nitro auto-import or `useRuntimeConfig`; every h3 helper
 * is imported by name, which is what makes the same handlers work in a bare
 * h3 app.
 */
import {
  createError,
  defineEventHandler,
  deleteCookie,
  getCookie,
  getMethod,
  getQuery,
  getRequestURL,
  readBody,
  sendRedirect,
  setCookie,
  setResponseHeader,
  setResponseStatus,
} from 'h3'
import type { EventHandler } from 'h3'

import { scopeDescriptions } from '../config.js'
import { clientIp, cors, handledPreflight, html, isHttps, noStore, readFormOrJson, safeReturnTo } from '../http.js'
import {
  FLOW_TTL_MS, START_RATE_LIMIT, authorizeUrl, emailAllowed, exchangeCode, fetchDiscovery,
  fetchJwks, googleEndpoints, googleProviders, linkTarget, newFlowState, openFlow, sealFlow,
  verifyIdToken,
} from '../identity/google.js'
import { attemptLogin } from '../identity/login.js'
import {
  checkLoginCsrf, checkSessionCsrf, createUserSession, destroySession, issueLoginCsrf,
  readSession, sessionCsrf,
} from '../identity/sessions.js'
import {
  authorizeFields, errorRedirect, hasConsent, issueCode, readAuthorizeParams, validateAuthorize,
} from '../oauth/authorize.js'
import { authorizationServerMetadata as asMetadata, protectedResourceMetadata as prMetadata } from '../oauth/metadata.js'
import { handleRegister } from '../oauth/register.js'
import { handleRevoke, handleTokenRequest } from '../oauth/token.js'
import { requireBearer } from '../resource/index.js'
import type { AuthRuntime } from '../runtime.js'
import { safeEqual } from '../tokens.js'

const GOOGLE_PROVIDER = 'google'

/** The metadata documents, cacheable for 5 minutes — they only change on deploy. */
function metadataHandler(build: () => Record<string, any>): EventHandler {
  return defineEventHandler((event) => {
    if (handledPreflight(event)) return null
    cors(event)
    const m = getMethod(event)
    if (m !== 'GET' && m !== 'HEAD') {
      throw createError({ statusCode: 405, statusMessage: 'Method Not Allowed' })
    }
    setResponseHeader(event, 'Cache-Control', 'public, max-age=300')
    return build()
  })
}

/** RFC 8414. Serve at /.well-known/oauth-authorization-server and .../mcp. */
export function authorizationServerMetadataHandler(rt: AuthRuntime): EventHandler {
  return metadataHandler(() => asMetadata(rt.config))
}

/** RFC 9728. Serve at /.well-known/oauth-protected-resource and .../mcp. */
export function protectedResourceMetadataHandler(rt: AuthRuntime): EventHandler {
  return metadataHandler(() => prMetadata(rt.config))
}

/**
 * GET /oauth/authorize.
 *
 * Four outcomes: an HTML error (client or redirect_uri unproven), an error
 * redirect (everything else), the login page with this whole request as the
 * return_to, or the consent screen — unless consent already covers these
 * scopes, in which case straight to the code.
 */
export function authorizeHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const url = getRequestURL(event)
    const params = readAuthorizeParams(getQuery(event) as Record<string, any>)

    const check = await validateAuthorize(rt, params)
    if (!check.ok) {
      if (check.fatal) {
        return html(event, rt.ui.errorPage(check.title, check.message, check.detail), 400)
      }
      return sendRedirect(event, errorRedirect(rt, check.redirectUri, check.error, check.description, check.state), 302)
    }

    const session = await readSession(rt, event)
    if (!session) {
      // Keep the exact request so the login POST can resume it verbatim.
      const returnTo = `/oauth/authorize${url.search}`
      return html(event, rt.ui.loginPage({
        csrf: issueLoginCsrf(rt, event),
        returnTo,
        clientName: check.client.name,
        providers: googleProviders(rt.config.google, returnTo),
      }))
    }

    if (await hasConsent(rt, session.user.id, check.client.clientId, check.scopes)) {
      const location = await issueCode(rt, {
        user: session.user,
        client: check.client,
        redirectUri: check.redirectUri,
        scopes: check.scopes,
        params: check.params,
        ip: clientIp(event),
      })
      return sendRedirect(event, location, 302)
    }

    return html(event, rt.ui.consentPage({
      clientName: check.client.name,
      clientId: check.client.clientId,
      scopes: check.scopes,
      username: session.user.username,
      csrf: sessionCsrf(rt, session.raw),
      fields: authorizeFields(check.params),
      scopeFallback: scopeDescriptions(rt.config),
    }))
  })
}

/**
 * POST /oauth/consent.
 *
 * The form's hidden fields are input from the browser, not server state, so
 * every authorize parameter is validated again here before a code is minted.
 * The CSRF token is an HMAC over the session, so a form harvested from one
 * session cannot be submitted from another.
 */
export function consentHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const body = await readFormOrJson(event)
    const session = await readSession(rt, event)
    if (!session) {
      return html(event, rt.ui.errorPage('Signed out', 'Your session expired before you answered. Start the connection again.'), 401)
    }
    if (!checkSessionCsrf(rt, session.raw, body.csrf)) {
      return html(event, rt.ui.errorPage('Bad request', 'That form is no longer valid. Start the connection again.'), 400)
    }

    const params = readAuthorizeParams(body)
    const check = await validateAuthorize(rt, params)
    if (!check.ok) {
      if (check.fatal) {
        return html(event, rt.ui.errorPage(check.title, check.message, check.detail), 400)
      }
      return sendRedirect(event, errorRedirect(rt, check.redirectUri, check.error, check.description, check.state), 302)
    }

    const store = rt.store
    const ip = clientIp(event)

    if (String(body.decision ?? '') !== 'approve') {
      await store.logEvent({
        kind: 'consent_denied',
        userId: session.user.id,
        clientId: check.client.clientId,
        ip,
        detail: { scopes: check.scopes },
      })
      return sendRedirect(event, errorRedirect(rt, check.redirectUri, 'access_denied', 'the user denied the request', check.params.state), 302)
    }

    // Union with anything already granted, so approving read after write does
    // not silently take write away.
    const existing = await store.getConsent(session.user.id, check.client.clientId)
    const merged = Array.from(new Set([...(existing?.scopes ?? []), ...check.scopes]))
    await store.upsertConsent(session.user.id, check.client.clientId, merged)
    await store.logEvent({
      kind: 'consent_granted',
      userId: session.user.id,
      clientId: check.client.clientId,
      ip,
      detail: { scopes: check.scopes, granted: merged },
    })

    const location = await issueCode(rt, {
      user: session.user,
      client: check.client,
      redirectUri: check.redirectUri,
      scopes: check.scopes,
      params: check.params,
      ip,
    })
    return sendRedirect(event, location, 302)
  })
}

/** POST /oauth/token. Public client, PKCE only, no client secret. */
export function tokenHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    if (handledPreflight(event)) return null
    cors(event)
    noStore(event)
    if (getMethod(event) !== 'POST') {
      throw createError({ statusCode: 405, statusMessage: 'Method Not Allowed' })
    }

    const body = await readFormOrJson(event)
    const result = await handleTokenRequest(rt, body, clientIp(event))

    if (!result.ok) {
      setResponseStatus(event, result.status)
      if (result.status === 401) {
        setResponseHeader(event, 'WWW-Authenticate', 'Bearer')
      }
      return { error: result.error, error_description: result.description }
    }
    return result.body
  })
}

function safeJson(raw: string): any {
  try {
    return JSON.parse(raw)
  }
  catch {
    return null
  }
}

/** POST /oauth/register — RFC 7591 dynamic client registration. */
export function registerHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    if (handledPreflight(event)) return null
    cors(event)
    noStore(event)
    if (getMethod(event) !== 'POST') {
      throw createError({ statusCode: 405, statusMessage: 'Method Not Allowed' })
    }

    const body = await readBody(event).catch(() => null)
    const parsed = typeof body === 'string' ? safeJson(body) : body
    const result = await handleRegister(rt, parsed, clientIp(event))

    if (!result.ok) {
      setResponseStatus(event, result.status)
      return { error: result.error, error_description: result.description }
    }
    setResponseStatus(event, 201)
    return result.body
  })
}

/** POST /oauth/revoke — RFC 7009. Always 200. */
export function revokeHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    if (handledPreflight(event)) return null
    cors(event)
    noStore(event)
    if (getMethod(event) !== 'POST') {
      throw createError({ statusCode: 405, statusMessage: 'Method Not Allowed' })
    }

    const body = await readFormOrJson(event)
    await handleRevoke(rt, body, clientIp(event))
    setResponseStatus(event, 200)
    return {}
  })
}

/**
 * GET /oauth/login. Also reachable on its own, so a human can establish a
 * session without an OAuth flow in front of it.
 */
export function loginPageHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const returnTo = safeReturnTo(getQuery(event).return_to)

    // Already signed in and nothing to resume: nothing to do here.
    const existing = await readSession(rt, event)
    if (existing && !returnTo) {
      return sendRedirect(event, '/', 302)
    }
    if (existing && returnTo) {
      return sendRedirect(event, returnTo, 302)
    }

    return html(event, rt.ui.loginPage({
      csrf: issueLoginCsrf(rt, event),
      returnTo: returnTo ?? undefined,
      providers: googleProviders(rt.config.google, returnTo),
    }))
  })
}

/**
 * POST /oauth/login. Username + password + TOTP in one step.
 *
 * Failures re-render the same page with a generic message: which of the three
 * fields was wrong is not the client's business.
 */
export function loginSubmitHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const body = await readFormOrJson(event)
    const returnTo = safeReturnTo(body.return_to)
    const username = String(body.username ?? '')

    const rerender = (error: string, status: number) => html(event, rt.ui.loginPage({
      csrf: issueLoginCsrf(rt, event),
      returnTo: returnTo ?? undefined,
      username,
      error,
    }), status)

    if (!checkLoginCsrf(rt, event, body.csrf)) {
      return rerender('Your sign-in form expired. Try again.', 400)
    }

    const result = await attemptLogin(rt, event, {
      username,
      password: String(body.password ?? ''),
      code: String(body.code ?? ''),
    })

    if (!result.ok) {
      if (result.status === 429) {
        setResponseHeader(event, 'Retry-After', result.retryAfterSeconds)
      }
      return rerender(result.message, result.status)
    }

    await createUserSession(rt, event, result.user)
    return sendRedirect(event, returnTo ?? '/', 302)
  })
}

/**
 * POST /oauth/logout. Revokes the session row as well as dropping the cookie,
 * so a copied cookie dies too.
 */
export function logoutHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const userId = await destroySession(rt, event)
    if (userId) {
      await rt.store.logEvent({ kind: 'logout', userId, ip: clientIp(event) })
    }
    noStore(event)
    return { ok: true }
  })
}

/**
 * GET /oauth/whoami. The smallest possible resource-server route: it does
 * nothing except prove a bearer token works and show what it carries. Useful
 * for smoke tests and for debugging a client that says "connected" but cannot
 * call anything.
 */
export function whoamiHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const ctx = await requireBearer(rt, event, { scopes: rt.config.defaultScopes })
    const user = await rt.store.getUserById(ctx.userId)
    return {
      userId: ctx.userId,
      username: user?.username ?? null,
      clientId: ctx.clientId,
      scopes: ctx.scopes,
      tokenId: ctx.tokenId,
    }
  })
}

/**
 * GET /oauth/login/google — start "Continue with Google".
 *
 * Mints state + PKCE verifier + nonce, seals them into a ten-minute cookie
 * scoped to this flow's own path, and hands the browser to Google. Nothing is
 * written to the database except the audit event, which doubles as the rate
 * limiter's counter.
 *
 * 404 when Google is not configured: an unconfigured provider should not even
 * admit to existing.
 */
export function googleStartHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const cfg = rt.config
    if (!cfg.google.configured) {
      throw createError({ statusCode: 404, statusMessage: 'Not Found' })
    }

    const store = rt.store
    const ip = clientIp(event)

    // Cheap per-IP budget. The audit trail is already the record of every start,
    // so the limiter needs no table of its own.
    const since = new Date(Date.now() - START_RATE_LIMIT.windowMs)
    if (await store.countRecentEvents('federated_start', ip, since) >= START_RATE_LIMIT.max) {
      setResponseHeader(event, 'Retry-After', Math.ceil(START_RATE_LIMIT.windowMs / 1000))
      return html(event, rt.ui.errorPage('Slow down', 'Too many sign-in attempts from this address. Try again later.'), 429)
    }

    const returnTo = safeReturnTo(getQuery(event).return_to)
    const flow = newFlowState(returnTo)

    setCookie(event, cfg.cookies.googleFlow, sealFlow(flow, cfg.sessionSecret), {
      httpOnly: true,
      sameSite: 'lax',
      path: '/oauth/login/google',
      secure: isHttps(event, cfg.issuer),
      maxAge: Math.floor(FLOW_TTL_MS / 1000),
    })

    await store.logEvent({
      kind: 'federated_start',
      ip,
      detail: { provider: GOOGLE_PROVIDER, resuming: Boolean(returnTo) },
    })

    noStore(event)
    return sendRedirect(event, authorizeUrl(cfg.google, cfg.issuer, flow), 302)
  })
}

/**
 * GET /oauth/login/google/callback — finish "Continue with Google".
 *
 * Order matters and is not negotiable: open the flow cookie, match `state`,
 * exchange the code with the PKCE verifier, verify the id_token's signature
 * against Google's JWKS, then check iss / aud / exp / nonce, then require a
 * verified email on the allowlist. Only after all of that does a session exist.
 *
 * Google enforces its own second factor, so this path does not ask for TOTP.
 * Password + TOTP stays as the break-glass login.
 *
 * Every failure renders a terminal HTML page. There is no redirect target to
 * carry an error to — the only URL we hold at this point came out of a cookie
 * we just refused to trust.
 */
export function googleCallbackHandler(rt: AuthRuntime): EventHandler {
  return defineEventHandler(async (event) => {
    const cfg = rt.config
    if (!cfg.google.configured) {
      throw createError({ statusCode: 404, statusMessage: 'Not Found' })
    }

    const store = rt.store
    const ip = clientIp(event)
    const query = getQuery(event) as Record<string, any>

    // The flow is single-use whatever happens next.
    const sealed = getCookie(event, cfg.cookies.googleFlow)
    deleteCookie(event, cfg.cookies.googleFlow, { path: '/oauth/login/google' })
    const flow = openFlow(sealed, cfg.sessionSecret)

    /** Terminal page. `reason` is for the audit trail; the page says less. */
    const stop = async (kind: string, reason: string, title: string, message: string, status: number) => {
      await store.logEvent({ kind, ip, detail: { provider: GOOGLE_PROVIDER, reason } })
      noStore(event)
      return html(event, rt.ui.errorPage(title, message), status)
    }

    if (query.error) {
      return stop('federated_error', `google:${String(query.error).slice(0, 64)}`,
        'Sign-in cancelled', 'Google did not complete the sign-in. Try again.', 400)
    }
    if (!flow) {
      return stop('federated_error', 'no_flow',
        'Sign-in expired', 'That sign-in took too long or was started somewhere else. Start again from the sign-in page.', 400)
    }

    const state = String(query.state ?? '')
    if (!state || !safeEqual(state, flow.state)) {
      return stop('federated_error', 'state_mismatch',
        'Sign-in rejected', 'That sign-in could not be matched to a request from this browser.', 400)
    }

    const code = String(query.code ?? '')
    if (!code) {
      return stop('federated_error', 'no_code',
        'Sign-in rejected', 'Google returned no authorization code.', 400)
    }

    // ── exchange + verify ───────────────────────────────────────────────
    let idToken: string
    try {
      const tokens = await exchangeCode(cfg.google, cfg.issuer, code, flow.verifier)
      idToken = String(tokens.id_token ?? '')
      if (!idToken) throw new Error('no id_token in the token response')
    }
    catch (err: any) {
      return stop('federated_error', `exchange:${String(err?.message ?? 'failed').slice(0, 120)}`,
        'Sign-in failed', 'The exchange with Google could not be completed. Try again.', 502)
    }

    const endpoints = googleEndpoints(cfg.google)
    let claims
    try {
      const discovery = await fetchDiscovery(endpoints)
      const jwksUri = String(discovery.jwks_uri ?? '')
      if (!jwksUri) throw new Error('discovery document has no jwks_uri')
      const jwks = await fetchJwks(jwksUri)
      const verified = verifyIdToken(idToken, {
        jwks,
        clientId: cfg.google.clientId,
        issuers: endpoints.issuers,
        nonce: flow.nonce,
      })
      if (!verified.ok) {
        return stop('federated_error', `idtoken:${verified.reason}`,
          'Sign-in rejected', 'The identity Google returned could not be verified.', 400)
      }
      claims = verified.claims
    }
    catch (err: any) {
      return stop('federated_error', `jwks:${String(err?.message ?? 'failed').slice(0, 120)}`,
        'Sign-in failed', 'Google could not be reached to verify the sign-in. Try again.', 502)
    }

    // ── allowlist ───────────────────────────────────────────────────────
    if (!emailAllowed(claims.email, cfg.google.allowedEmails)) {
      await store.logEvent({
        kind: 'federated_denied',
        ip,
        detail: { provider: GOOGLE_PROVIDER, reason: 'not_allowlisted', email: claims.email },
      })
      await store.recordLoginAttempt(null, ip, false)
      noStore(event)
      return html(event, rt.ui.errorPage(
        'Not allowed',
        `This Google account is not allowed to sign in to ${rt.ui.theme.brand}.`,
        claims.email,
      ), 403)
    }

    // ── which account ───────────────────────────────────────────────────
    const existing = await store.getFederatedIdentity(GOOGLE_PROVIDER, claims.sub)
    let user = existing ? await store.getUserById(existing.userId) : null

    if (existing && (!user || user.disabled)) {
      return stop('federated_denied', 'linked_user_unavailable',
        'Not allowed', 'The account linked to this Google account is disabled.', 403)
    }

    if (!user) {
      // First sight of this Google account. This server has one human; link to
      // them if the database agrees, and refuse to guess if it does not.
      const candidate = linkTarget(await store.listActiveUsers(2))
      if (!candidate) {
        return stop('federated_denied', 'no_link_target',
          'Not allowed', 'This Google account is not linked to an account here.', 403)
      }
      user = candidate
      await store.upsertFederatedIdentity({
        provider: GOOGLE_PROVIDER,
        subject: claims.sub,
        userId: user.id,
        email: claims.email,
        emailVerified: true,
      })
      await store.logEvent({
        kind: 'federated_linked',
        userId: user.id,
        ip,
        detail: { provider: GOOGLE_PROVIDER, email: claims.email, username: user.username },
      })
    }
    else {
      await store.upsertFederatedIdentity({
        provider: GOOGLE_PROVIDER,
        subject: claims.sub,
        userId: user.id,
        email: claims.email,
        emailVerified: true,
      })
    }

    // ── session ─────────────────────────────────────────────────────────
    // Same helper, same cookie, same lifetime as password + TOTP. Google's own
    // 2FA is the second factor, so there is no code to ask for here.
    await store.recordLoginAttempt(user.username, ip, true)
    await createUserSession(rt, event, user)
    await store.logEvent({
      kind: 'login_success',
      userId: user.id,
      ip,
      detail: { username: user.username, method: GOOGLE_PROVIDER },
    })

    noStore(event)
    return sendRedirect(event, flow.returnTo ?? '/', 302)
  })
}

export interface AuthHandlers {
  authorizationServerMetadata: EventHandler
  protectedResourceMetadata: EventHandler
  authorize: EventHandler
  consent: EventHandler
  token: EventHandler
  register: EventHandler
  revoke: EventHandler
  loginPage: EventHandler
  loginSubmit: EventHandler
  logout: EventHandler
  whoami: EventHandler
  googleStart: EventHandler
  googleCallback: EventHandler
}

export function createHandlers(rt: AuthRuntime): AuthHandlers {
  return {
    authorizationServerMetadata: authorizationServerMetadataHandler(rt),
    protectedResourceMetadata: protectedResourceMetadataHandler(rt),
    authorize: authorizeHandler(rt),
    consent: consentHandler(rt),
    token: tokenHandler(rt),
    register: registerHandler(rt),
    revoke: revokeHandler(rt),
    loginPage: loginPageHandler(rt),
    loginSubmit: loginSubmitHandler(rt),
    logout: logoutHandler(rt),
    whoami: whoamiHandler(rt),
    googleStart: googleStartHandler(rt),
    googleCallback: googleCallbackHandler(rt),
  }
}
