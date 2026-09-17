/**
 * `handroll serve` — the standalone deployment.
 *
 * One process, one port, Postgres behind it. Everything it needs comes from
 * the environment, because that is what a container gives you, and every
 * variable is validated before the socket is opened: a server that boots with
 * a 12-character session secret and fails at the first login is worse than one
 * that refuses to start and says so.
 *
 * The loader is a pure function of an environment object — no process, no
 * side effects — so the validation rules are testable and the error messages
 * are assertions rather than hopes.
 */
import process from 'node:process'
import type { ScopeDef } from '../config.js'
import { currentSigningKey } from '../oidc/keys.js'
import { createPostgresStore } from '../postgres/index.js'
import type { PostgresStore } from '../postgres/index.js'
import { createServer } from '../server.js'
import type { HandrollServer } from '../server.js'
import { createUi } from '../ui/index.js'

/** A configuration that cannot work. The message names the variable. */
export class ServeConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ServeConfigError'
  }
}

export interface ServeConfig {
  issuer: string
  /** Empty when HANDROLL_RESOURCE is unset: tokens are then bound to the issuer. */
  resource: string
  sessionSecret: string
  databaseUrl: string
  schema: string
  redirectOrigins: string
  scopes: ScopeDef[]
  brand: string
  product: string
  tagline: string
  privacyUrl: string
  termsUrl: string
  accent: string
  totpIssuer: string
  google: { clientId: string, clientSecret: string, allowedEmails: string }
  sessionDays: number
  trustProxy: boolean
  host: string
  port: number
  skipMigrate: boolean
  /** Non-fatal things worth saying out loud at boot. */
  warnings: string[]
}

export const DEFAULT_PORT = 8788
export const DEFAULT_HOST = '0.0.0.0'
export const DEFAULT_SCHEMA = 'auth'
export const DEFAULT_SESSION_DAYS = 7

type Env = Record<string, string | undefined>

function str(env: Env, name: string): string {
  return String(env[name] ?? '').trim()
}

function bool(env: Env, name: string): boolean {
  const v = str(env, name).toLowerCase()
  return v === '1' || v === 'true' || v === 'yes' || v === 'on'
}

/**
 * Scope definitions from one environment variable.
 *
 * Two spellings, because one of them has to survive a docker-compose file:
 *
 *   demo:read:Read demo data,demo:write:Write demo data
 *   [{"name":"demo:read","description":"Read demo data"}]   (or {"demo:read":"…"})
 *
 * In the short form the name runs to the last colon before the first space,
 * which is what lets a namespaced name like `demo:read` keep its colon while
 * the description keeps its words. A description containing a comma needs the
 * JSON form; the short form splits on commas.
 */
export function parseScopes(raw: string | undefined | null): ScopeDef[] {
  const text = String(raw ?? '').trim()
  if (!text) return []

  if (text.startsWith('[') || text.startsWith('{')) {
    let parsed: any
    try {
      parsed = JSON.parse(text)
    }
    catch {
      throw new ServeConfigError('HANDROLL_SCOPES looks like JSON but does not parse')
    }
    const out: ScopeDef[] = []
    if (Array.isArray(parsed)) {
      for (const entry of parsed) {
        const name = String(entry?.name ?? '').trim()
        if (!name) throw new ServeConfigError('HANDROLL_SCOPES: every entry needs a "name"')
        out.push({ name, description: String(entry?.description ?? name) })
      }
    }
    else if (parsed && typeof parsed === 'object') {
      for (const [name, description] of Object.entries(parsed as Record<string, unknown>)) {
        if (!name.trim()) continue
        out.push({ name: name.trim(), description: String(description ?? name) })
      }
    }
    if (!out.length) throw new ServeConfigError('HANDROLL_SCOPES parsed to no scopes')
    return out
  }

  const out: ScopeDef[] = []
  for (const chunk of text.split(',')) {
    const entry = chunk.trim()
    if (!entry) continue
    const head = entry.split(' ')[0]
    const cut = head.lastIndexOf(':')
    if (cut <= 0) {
      out.push({ name: entry.split(' ')[0], description: entry.split(' ')[0] })
      continue
    }
    const name = head.slice(0, cut)
    const description = entry.slice(cut + 1).trim()
    out.push({ name, description: description || name })
  }
  if (!out.length) throw new ServeConfigError('HANDROLL_SCOPES parsed to no scopes')
  return out
}

function parseUrl(value: string, name: string, opts: { requireHttps?: boolean } = {}): URL {
  let url: URL
  try {
    url = new URL(value)
  }
  catch {
    throw new ServeConfigError(`${name} must be an absolute URL (got ${JSON.stringify(value)})`)
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ServeConfigError(`${name} must be http or https (got ${url.protocol.replace(':', '')})`)
  }
  if (opts.requireHttps && url.protocol !== 'https:' && !isLoopback(url.hostname)) {
    throw new ServeConfigError(`${name} must be https unless it points at loopback (got ${value})`)
  }
  return url
}

function isLoopback(host: string): boolean {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]'
}

/**
 * Read and validate the whole configuration. Throws ServeConfigError naming
 * the offending variable; never reads process.env itself.
 */
export function loadServeConfig(env: Env): ServeConfig {
  const warnings: string[] = []

  const issuerRaw = str(env, 'HANDROLL_ISSUER')
  if (!issuerRaw) {
    throw new ServeConfigError('HANDROLL_ISSUER is not set — the public origin of this server, e.g. https://auth.example.com')
  }
  const issuerUrl = parseUrl(issuerRaw, 'HANDROLL_ISSUER', { requireHttps: true })
  if (issuerUrl.search || issuerUrl.hash) {
    throw new ServeConfigError('HANDROLL_ISSUER must be a bare origin (optionally a path), with no query or fragment')
  }
  const issuer = issuerRaw.replace(/\/+$/, '')
  if (issuerUrl.protocol === 'http:') {
    // parseUrl already refused http anywhere but loopback, so this is a local
    // run. Say what is different about it rather than implying it is a mistake.
    warnings.push('HANDROLL_ISSUER is http on loopback — session cookies will not carry Secure. Local testing only.')
  }

  const resourceRaw = str(env, 'HANDROLL_RESOURCE')
  let resource = ''
  if (resourceRaw) {
    parseUrl(resourceRaw, 'HANDROLL_RESOURCE')
    resource = resourceRaw.replace(/\/+$/, '')
  }

  const sessionSecret = str(env, 'HANDROLL_SESSION_SECRET') || str(env, 'NUXT_AUTH_SESSION_SECRET')
  if (!sessionSecret) {
    throw new ServeConfigError('HANDROLL_SESSION_SECRET is not set — 32+ random bytes: openssl rand -hex 32')
  }
  if (sessionSecret.length < 32) {
    throw new ServeConfigError(`HANDROLL_SESSION_SECRET must be at least 32 characters (got ${sessionSecret.length}): openssl rand -hex 32`)
  }

  const databaseUrl = str(env, 'HANDROLL_DATABASE_URL') || str(env, 'HANDROLL_DB_URL') || str(env, 'DATABASE_URL')
  if (!databaseUrl) {
    throw new ServeConfigError('HANDROLL_DATABASE_URL is not set — postgres://user:pass@host:5432/db')
  }
  if (!/^postgres(ql)?:\/\//i.test(databaseUrl)) {
    throw new ServeConfigError('HANDROLL_DATABASE_URL must be a postgres:// connection string')
  }

  const schema = str(env, 'HANDROLL_DB_SCHEMA') || DEFAULT_SCHEMA
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(schema)) {
    throw new ServeConfigError(`HANDROLL_DB_SCHEMA must be a plain identifier (got ${JSON.stringify(schema)})`)
  }

  const scopes = parseScopes(str(env, 'HANDROLL_SCOPES'))

  const portRaw = str(env, 'HANDROLL_PORT')
  let port = DEFAULT_PORT
  if (portRaw) {
    port = Number(portRaw)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new ServeConfigError(`HANDROLL_PORT must be a port number 1-65535 (got ${JSON.stringify(portRaw)})`)
    }
  }

  const daysRaw = str(env, 'HANDROLL_SESSION_DAYS')
  let sessionDays = DEFAULT_SESSION_DAYS
  if (daysRaw) {
    sessionDays = Number(daysRaw)
    if (!Number.isFinite(sessionDays) || sessionDays <= 0 || sessionDays > 365) {
      throw new ServeConfigError(`HANDROLL_SESSION_DAYS must be a positive number of days, at most 365 (got ${JSON.stringify(daysRaw)})`)
    }
  }

  const accent = str(env, 'HANDROLL_ACCENT')
  if (accent && !/^#[0-9a-fA-F]{3,8}$/.test(accent)) {
    throw new ServeConfigError(`HANDROLL_ACCENT must be a hex colour like #4ECDC4 (got ${JSON.stringify(accent)})`)
  }

  const googleId = str(env, 'HANDROLL_GOOGLE_CLIENT_ID')
  const googleSecret = str(env, 'HANDROLL_GOOGLE_CLIENT_SECRET')
  const googleEmails = str(env, 'HANDROLL_GOOGLE_ALLOWED_EMAILS')
  const googleSet = [googleId, googleSecret, googleEmails].filter(Boolean).length
  if (googleSet > 0 && googleSet < 3) {
    warnings.push('Continue with Google needs HANDROLL_GOOGLE_CLIENT_ID, _CLIENT_SECRET and _ALLOWED_EMAILS. Some are set, so the routes stay 404.')
  }

  const trustProxy = bool(env, 'HANDROLL_TRUST_PROXY')
  if (!trustProxy && issuerUrl.protocol === 'https:') {
    warnings.push('HANDROLL_TRUST_PROXY is off and the issuer is https — if something terminates TLS in front of this, set HANDROLL_TRUST_PROXY=1 or the session cookie loses its Secure flag.')
  }

  const product = str(env, 'HANDROLL_PRODUCT') || 'Account'

  return {
    issuer,
    resource,
    sessionSecret,
    databaseUrl,
    schema,
    redirectOrigins: str(env, 'HANDROLL_REDIRECT_ORIGINS'),
    scopes,
    brand: str(env, 'HANDROLL_BRAND') || 'HR',
    product,
    tagline: str(env, 'HANDROLL_TAGLINE') || issuerUrl.host,
    privacyUrl: str(env, 'HANDROLL_PRIVACY_URL'),
    termsUrl: str(env, 'HANDROLL_TERMS_URL'),
    accent,
    totpIssuer: str(env, 'HANDROLL_TOTP_ISSUER') || product,
    google: { clientId: googleId, clientSecret: googleSecret, allowedEmails: googleEmails },
    sessionDays,
    trustProxy,
    host: str(env, 'HANDROLL_HOST') || DEFAULT_HOST,
    port,
    skipMigrate: bool(env, 'HANDROLL_SKIP_MIGRATE'),
    warnings,
  }
}

/** The store `serve` runs against. Separate so `--check` can open one too. */
export function storeFor(cfg: ServeConfig): PostgresStore {
  return createPostgresStore({
    url: cfg.databaseUrl,
    schema: cfg.schema,
    options: { max: 10, idle_timeout: 30, connect_timeout: 10, onnotice: () => {} },
  })
}

/** Everything `createServer()` needs, from a validated ServeConfig. */
export function serverOptions(cfg: ServeConfig, store: PostgresStore) {
  const ui = createUi({
    brand: cfg.brand,
    product: cfg.product,
    tagline: cfg.tagline,
    palette: cfg.accent ? { accent: cfg.accent, accentHover: cfg.accent } : undefined,
    links: { privacy: cfg.privacyUrl || undefined, terms: cfg.termsUrl || undefined },
    scopeCopy: Object.fromEntries(cfg.scopes.map(s => [s.name, s.description])),
  })

  return {
    store,
    ui,
    issuer: cfg.issuer,
    // With no resource configured the issuer is the audience: tokens are still
    // bound to something, and the binding check in requireBearer still bites.
    resource: cfg.resource || cfg.issuer,
    sessionSecret: cfg.sessionSecret,
    redirectOrigins: cfg.redirectOrigins,
    scopes: cfg.scopes.length ? cfg.scopes : undefined,
    lifetimes: { sessionMs: Math.round(cfg.sessionDays * 24 * 60 * 60 * 1000) },
    totpIssuer: cfg.totpIssuer,
    resourceName: cfg.product,
    policyUri: cfg.privacyUrl,
    tosUri: cfg.termsUrl,
    google: {
      clientId: cfg.google.clientId,
      clientSecret: cfg.google.clientSecret,
      allowedEmails: cfg.google.allowedEmails,
    },
    trustProxy: cfg.trustProxy,
    configHint: {
      issuer: 'HANDROLL_ISSUER',
      resource: 'HANDROLL_RESOURCE',
      sessionSecret: 'HANDROLL_SESSION_SECRET',
    },
  }
}

export interface ServeOptions {
  env?: Env
  log?: (line: string) => void
  /** Validate configuration and database connectivity, then return. */
  check?: boolean
}

/**
 * Run the server, or check it. Returns the process exit code; a caller that
 * wants the running server uses createServer() directly.
 */
export async function serve(opts: ServeOptions = {}): Promise<number> {
  const env = opts.env ?? process.env
  const log = opts.log ?? ((line: string) => console.log(line))

  let cfg: ServeConfig
  try {
    cfg = loadServeConfig(env)
  }
  catch (err: any) {
    console.error(`handroll serve: ${err?.message ?? err}`)
    return 1
  }

  for (const warning of cfg.warnings) console.error(`handroll serve: warning: ${warning}`)

  const store = storeFor(cfg)

  if (opts.check) {
    try {
      await store.ping()
      log(`config ok — issuer ${cfg.issuer}, schema ${cfg.schema}, database reachable`)
      return 0
    }
    catch (err: any) {
      console.error(`handroll serve: HANDROLL_DATABASE_URL is set but the database did not answer: ${err?.message ?? err}`)
      return 1
    }
    finally {
      await store.close()
    }
  }

  let server: HandrollServer
  try {
    server = createServer(serverOptions(cfg, store))
  }
  catch (err: any) {
    console.error(`handroll serve: ${err?.message ?? err}`)
    await store.close()
    return 1
  }

  try {
    if (!cfg.skipMigrate) {
      await store.migrate()
      log(`schema ${cfg.schema} is up to date`)
    }
    // Make the signing key now rather than on the first id_token: a cold
    // start under load is the wrong moment to find out the key table is
    // unwritable.
    const key = await currentSigningKey(server.auth.runtime)
    log(`id_token signing key ${key.kid} (${key.alg})`)
    await server.listen({ host: cfg.host, port: cfg.port })
  }
  catch (err: any) {
    console.error(`handroll serve: failed to start: ${err?.message ?? err}`)
    await server.close()
    return 1
  }

  log(`handroll listening on http://${cfg.host}:${cfg.port} — issuer ${cfg.issuer}${cfg.resource ? `, resource ${cfg.resource}` : ''}, trust_proxy ${cfg.trustProxy ? 'on' : 'off'}`)
  for (const row of server.routes) log(`  ${row.method.padEnd(4)} ${row.path}`)

  const stop = async (signal: string) => {
    log(`${signal}: draining`)
    await server.close()
    process.exit(0)
  }
  process.on('SIGTERM', () => void stop('SIGTERM'))
  process.on('SIGINT', () => void stop('SIGINT'))

  // Never resolves: the node server holds the loop open until a signal.
  return new Promise<number>(() => {})
}
