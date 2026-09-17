/**
 * `createAuth()` — the one call a host app makes.
 *
 * It takes the three seams (config values, a Store, a page theme), resolves
 * them into a runtime, and hands back the route handlers plus the two
 * middleware factories. Everything downstream reads its configuration from
 * that runtime, so no module in this package ever touches `process.env`,
 * `useRuntimeConfig`, or a global singleton.
 *
 * Everything is resolved lazily, and the factory form
 *
 *   export const auth = createAuth(() => ({ ... useRuntimeConfig() ... }))
 *
 * exists so a Nitro app can read its runtime config without doing it at
 * bundle-init time. An app that ships auth switched off still boots; the
 * first request to an auth route is what raises the 500 naming the missing
 * environment variable.
 */
import type { H3Event } from 'h3'
import { resolveConfig } from './config.js'
import type { AuthConfig, AuthConfigOptions } from './config.js'
import { createHandlers } from './h3/index.js'
import type { AuthHandlers } from './h3/index.js'
import { readSession, readSessionByToken } from './identity/sessions.js'
import type { ActiveSession } from './identity/sessions.js'
import { getSession, requireBearer, requireSession } from './resource/index.js'
import type { AuthContext, RequireBearerOptions } from './resource/index.js'
import type { AuthRuntime } from './runtime.js'
import type { Store } from './store/index.js'
import { defaultUi } from './ui/index.js'
import type { Ui } from './ui/index.js'

export interface CreateAuthOptions extends AuthConfigOptions {
  /** Where every row lives. `auth-handroll/postgres` ships one. */
  store: Store
  /** Page renderer from `createUi()`. Omit for the stock theme. */
  ui?: Ui
}

export interface Auth {
  /** Resolved config. Reading it validates, so it throws a 500 when unset. */
  readonly config: AuthConfig
  readonly store: Store
  readonly ui: Ui
  /** The runtime, for anything that wants to call the lower-level functions. */
  readonly runtime: AuthRuntime
  handlers: AuthHandlers
  /** Access-token gate. Throws a 401 carrying the RFC 9728 challenge. */
  requireBearer(event: H3Event, opts?: RequireBearerOptions): Promise<AuthContext>
  /** Session gate. 401 on /api/*, otherwise a 302 to the login page. */
  requireSession(event: H3Event): Promise<ActiveSession>
  /** Nullable session read. Never throws for "not logged in". */
  getSession(event: H3Event): Promise<ActiveSession | null>
  /** Alias of getSession, kept because that is what most call sites are named after. */
  readSession(event: H3Event): Promise<ActiveSession | null>
  /** Same check from a raw session-cookie value; for WebSocket upgrade hooks and other places without an H3Event. */
  readSessionByToken(raw: string): Promise<ActiveSession | null>
  /** Drop the memoised options and config (env changed under us). Tests and dev only. */
  resetConfig(): void
}

export function createAuth(input: CreateAuthOptions | (() => CreateAuthOptions)): Auth {
  let options: CreateAuthOptions | null = typeof input === 'function' ? null : input
  let cached: AuthConfig | null = null

  const opts = (): CreateAuthOptions => {
    if (!options) options = (input as () => CreateAuthOptions)()
    return options
  }

  const config = (): AuthConfig => {
    if (!cached) cached = resolveConfig(opts())
    return cached
  }

  const runtime: AuthRuntime = {
    get config() {
      return config()
    },
    get store() {
      return opts().store
    },
    get ui() {
      return opts().ui ?? fallbackUi()
    },
  }

  let stockUi: Ui | null = null
  function fallbackUi(): Ui {
    if (!stockUi) stockUi = defaultUi()
    return stockUi
  }

  return {
    get config() {
      return config()
    },
    get store() {
      return opts().store
    },
    get ui() {
      return runtime.ui
    },
    runtime,
    handlers: createHandlers(runtime),
    requireBearer: (event, o) => requireBearer(runtime, event, o),
    requireSession: event => requireSession(runtime, event),
    getSession: event => getSession(runtime, event),
    readSession: event => readSession(runtime, event),
    readSessionByToken: raw => readSessionByToken(runtime, raw),
    resetConfig: () => {
      cached = null
      if (typeof input === 'function') options = null
    },
  }
}
