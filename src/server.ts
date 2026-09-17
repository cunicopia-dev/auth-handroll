/**
 * The standalone server: every handler this package has, mounted at the path
 * it is meant to live on, in one h3 app you can put in a container.
 *
 * The library form of handroll hands a Nuxt/Nitro app a bag of handlers and
 * lets the framework's file router decide where they answer. `scaffold` writes
 * that mapping into a repo. This module is the same mapping expressed once, in
 * code, for the case where there is no host app — just an issuer, a database
 * and a port.
 *
 * Only h3 and node:http. No second server framework, no express, so the
 * dependency surface of "run it standalone" is the same as "embed it".
 *
 * Three things exist here that the library form leaves to the host app:
 *
 *   /healthz   liveness for a container orchestrator: 200 when the store
 *              answered, 503 when it did not, no authentication either way.
 *   /          a 302 to the login page, so hitting the bare origin in a
 *              browser does something useful.
 *   the resource itself — when HANDROLL_RESOURCE names a path on this origin,
 *              that path answers with the RFC 9728 challenge and, with a good
 *              token, the token's own claims. It is not an application. It is
 *              the smallest thing that proves the whole chain works end to
 *              end before you point a real application at it.
 */
import { createApp, createError, createRouter, defineEventHandler, sendRedirect, setResponseHeader, setResponseStatus, toNodeListener } from 'h3'
import type { App, EventHandler } from 'h3'
import { createServer as createNodeServer } from 'node:http'
import type { Server as NodeServer } from 'node:http'

import { createAuth } from './core.js'
import type { Auth, CreateAuthOptions } from './core.js'
import { cors, handledPreflight, noStore } from './http.js'

export interface ServerOptions extends CreateAuthOptions {
  /**
   * Believe X-Forwarded-Proto / -Host / -For. Off by default: this process is
   * the thing on the socket, and a forwarded header from an untrusted peer
   * decides whether the session cookie gets its Secure flag. Turn it on when,
   * and only when, something you run terminates TLS in front of it.
   */
  trustProxy?: boolean
  /**
   * Mount the built-in protected resource. Default true whenever `resource`
   * names a path on the issuer's origin. Set false to serve only the
   * authorization server and let your own application own that path.
   */
  builtinResource?: boolean
}

/** One row of the mounted route table. Used by the startup log and the tests. */
export interface RouteEntry {
  /** 'GET', 'POST', or 'ALL' when the handler answers every method itself. */
  method: 'GET' | 'POST' | 'ALL'
  path: string
  /** Which handler answers, by its name in `auth.handlers` plus the local extras. */
  handler: string
}

export interface HandrollServer {
  /** The h3 app. `toNodeListener(app)` if you want to serve it yourself. */
  app: App
  /** The Auth the handlers were built from — config, store, gates. */
  auth: Auth
  /** Every path this app answers, in mount order. */
  routes: RouteEntry[]
  /** Start listening. Resolves once the socket is bound. */
  listen(opts?: { host?: string, port?: number }): Promise<NodeServer>
  /** Stop listening and close the store. Safe to call twice. */
  close(): Promise<void>
}

/**
 * The path a resource on our own origin lives at, or null.
 *
 * `https://example.com` + `https://example.com/mcp` → `/mcp`. A resource on
 * another origin, or one that *is* the issuer, has no local path: there is
 * nothing for this process to mount and no path-suffixed spelling of the
 * well-known documents to serve.
 */
export function resourcePathOf(issuer: string, resource: string): string | null {
  const iss = String(issuer || '').replace(/\/+$/, '')
  const res = String(resource || '').replace(/\/+$/, '')
  if (!iss || !res) return null
  if (res === iss) return null
  if (!res.startsWith(`${iss}/`)) return null
  const path = res.slice(iss.length)
  return path.length > 1 ? path : null
}

/**
 * Every route the standalone server answers, in mount order.
 *
 * This is the same map `handroll scaffold` writes into a Nuxt app, with the
 * hard-coded `/mcp` suffix generalised to whatever path the configured
 * resource actually has. Both spellings of each well-known document are
 * served because clients disagree about whether the resource path belongs in
 * the URL, and a 404 on the one a client tries first reads as "no OAuth here".
 */
export function routeTable(opts: { resourcePath?: string | null, builtinResource?: boolean } = {}): RouteEntry[] {
  const suffix = opts.resourcePath ?? null
  const rows: RouteEntry[] = [
    { method: 'GET', path: '/healthz', handler: 'healthz' },
    { method: 'GET', path: '/', handler: 'root' },

    { method: 'ALL', path: '/.well-known/oauth-authorization-server', handler: 'authorizationServerMetadata' },
    { method: 'ALL', path: '/.well-known/openid-configuration', handler: 'openidConfiguration' },
    { method: 'ALL', path: '/.well-known/oauth-protected-resource', handler: 'protectedResourceMetadata' },
  ]
  if (suffix) {
    rows.push(
      { method: 'ALL', path: `/.well-known/oauth-authorization-server${suffix}`, handler: 'authorizationServerMetadata' },
      { method: 'ALL', path: `/.well-known/openid-configuration${suffix}`, handler: 'openidConfiguration' },
      { method: 'ALL', path: `/.well-known/oauth-protected-resource${suffix}`, handler: 'protectedResourceMetadata' },
    )
  }
  rows.push(
    { method: 'GET', path: '/oauth/authorize', handler: 'authorize' },
    { method: 'POST', path: '/oauth/consent', handler: 'consent' },
    { method: 'ALL', path: '/oauth/token', handler: 'token' },
    { method: 'ALL', path: '/oauth/register', handler: 'register' },
    { method: 'ALL', path: '/oauth/revoke', handler: 'revoke' },
    { method: 'GET', path: '/oauth/login', handler: 'loginPage' },
    { method: 'POST', path: '/oauth/login', handler: 'loginSubmit' },
    { method: 'POST', path: '/oauth/logout', handler: 'logout' },
    { method: 'GET', path: '/oauth/whoami', handler: 'whoami' },
    { method: 'GET', path: '/oauth/login/google', handler: 'googleStart' },
    { method: 'GET', path: '/oauth/login/google/callback', handler: 'googleCallback' },
    { method: 'ALL', path: '/oauth/jwks.json', handler: 'jwks' },
    { method: 'ALL', path: '/oauth/userinfo', handler: 'userinfo' },
    { method: 'ALL', path: '/oauth/end_session', handler: 'endSession' },
  )
  if (suffix && opts.builtinResource !== false) {
    rows.push({ method: 'ALL', path: suffix, handler: 'resource' })
  }
  return rows
}

/**
 * The built-in protected resource.
 *
 * An MCP client's first move is an unauthenticated call to the resource; the
 * 401 it gets back, with the RFC 9728 pointer in WWW-Authenticate, is the only
 * thing that starts discovery. Without an application mounted there, that
 * first move would 404 and every client would report "connection failed".
 *
 * So this answers: 401 with the challenge for no or bad token, 403 for a token
 * missing the default scopes, and 200 with what the token carries otherwise.
 * It is a mirror, not an API — but it is enough to prove the chain, which is
 * what `handroll-conform` and a human with curl both need.
 */
function resourceHandler(auth: Auth): EventHandler {
  return defineEventHandler(async (event) => {
    if (handledPreflight(event)) return null
    cors(event)
    noStore(event)
    const ctx = await auth.requireBearer(event, { scopes: auth.config.defaultScopes })
    const user = await auth.store.getUserById(ctx.userId)
    return {
      resource: auth.config.resource,
      sub: ctx.userId,
      username: user?.username ?? null,
      client_id: ctx.clientId,
      scope: ctx.scopes.join(' '),
      token_id: ctx.tokenId,
      note: 'handroll built-in resource: it proves the token, it is not your application',
    }
  })
}

/**
 * Liveness. 200 when the store answered, 503 when it did not.
 *
 * The failure reason goes to stderr, not to the body: this route is
 * unauthenticated and a connection error names hosts and ports.
 */
function healthHandler(auth: Auth, log: (line: string) => void): EventHandler {
  return defineEventHandler(async (event) => {
    setResponseHeader(event, 'Cache-Control', 'no-store')
    try {
      const store = auth.store
      if (store.ping) await store.ping()
      else await store.listSigningKeys()
      return { ok: true, store: 'up' }
    }
    catch (err: any) {
      log(`healthz: store unreachable: ${err?.message ?? err}`)
      setResponseStatus(event, 503)
      return { ok: false, store: 'down' }
    }
  })
}

/**
 * Build the app. Nothing here touches the network or the database — a caller
 * that only wants to inspect `routes` pays nothing for it.
 */
export function createServer(options: ServerOptions): HandrollServer {
  const auth = createAuth(options)
  const cfg = auth.config
  const trustProxy = options.trustProxy === true
  const errLog = (line: string) => console.error(`handroll: ${line}`)

  const resourcePath = resourcePathOf(cfg.issuer, cfg.resource)
  const routes = routeTable({ resourcePath, builtinResource: options.builtinResource })

  const h = auth.handlers
  const extras: Record<string, EventHandler> = {
    healthz: healthHandler(auth, errLog),
    root: defineEventHandler(event => sendRedirect(event, '/oauth/login', 302)),
    resource: resourceHandler(auth),
  }

  const router = createRouter()
  const methodBound = new Set<string>()
  for (const row of routes) {
    const handler = (h as unknown as Record<string, EventHandler>)[row.handler] ?? extras[row.handler]
    if (!handler) throw new Error(`handroll: no handler named ${row.handler}`)
    if (row.method === 'ALL') {
      router.use(row.path, handler)
      continue
    }
    if (row.method === 'GET') router.get(row.path, handler)
    else router.post(row.path, handler)
    methodBound.add(row.path)
  }
  // A path that exists but does not take this verb is a 405. Without this the
  // router's own answer is a 404, which tells a client the endpoint is absent
  // when it is right there.
  const methodNotAllowed = defineEventHandler(() => {
    throw createError({ statusCode: 405, statusMessage: 'Method Not Allowed' })
  })
  for (const path of methodBound) router.use(path, methodNotAllowed)

  const app = createApp({
    onRequest(event) {
      // The gate `clientIp()` and `isHttps()` read. Set on every request
      // rather than once, because it is per-request state everywhere else.
      event.context.trustProxy = trustProxy
      if (trustProxy) {
        const forwarded = event.node.req.headers['x-forwarded-host']
        const host = (Array.isArray(forwarded) ? forwarded[0] : forwarded || '').split(',')[0].trim()
        if (host) event.node.req.headers.host = host
      }
      // Defaults. A handler that needs something else — the metadata
      // documents want to be cached — overwrites its own header afterwards.
      setResponseHeader(event, 'X-Content-Type-Options', 'nosniff')
      setResponseHeader(event, 'Referrer-Policy', 'no-referrer')
      setResponseHeader(event, 'X-Frame-Options', 'DENY')
      setResponseHeader(event, 'Cache-Control', 'no-store')
    },
    onError(error) {
      if (!error.statusCode || error.statusCode >= 500) errLog(`unhandled: ${error.message}`)
    },
  })
  app.use(router)

  let node: NodeServer | null = null
  let closed = false

  return {
    app,
    auth,
    routes,
    async listen(opts = {}) {
      const host = opts.host ?? '0.0.0.0'
      const port = opts.port ?? 8788
      const server = createNodeServer(toNodeListener(app))
      node = server
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject)
        server.listen(port, host, () => {
          server.off('error', reject)
          resolve()
        })
      })
      return server
    },
    async close() {
      if (closed) return
      closed = true
      if (node) {
        const server = node
        node = null
        await new Promise<void>(resolve => server.close(() => resolve()))
      }
      await auth.store.close?.()
    },
  }
}
