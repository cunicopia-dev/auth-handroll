/**
 * The config seam. One plain object, built once by `createAuth()`, so nothing
 * else in the package has to know where the values came from — no
 * `useRuntimeConfig`, no `process.env` reads outside the adapters.
 *
 * Three values have no sane default and the whole thing is unsafe without
 * them, so a missing one is a loud 500 naming the env var rather than a
 * half-working authorization server.
 */

export interface ScopeDef {
  name: string
  description: string
}

/**
 * "Continue with Google". This server stays the authorization server; Google
 * only replaces the password + TOTP step, so this is the config of an OIDC
 * *client*, not of another issuer.
 */
export interface GoogleConfig {
  clientId: string
  clientSecret: string
  /** Lowercased and trimmed. Empty means nobody may sign in with Google. */
  allowedEmails: string[]
  /** Origin serving Google's OIDC endpoints. Empty means the real Google; the smoke test points it at a local fake. */
  issuerBase: string
  /** All three of id, secret and one allowed email. Anything less and the routes are 404 and the button is gone. */
  configured: boolean
}

/** Cookie names. Changing one signs everybody out; nothing else. */
export interface CookieNames {
  session: string
  loginCsrf: string
  googleFlow: string
}

export interface Lifetimes {
  sessionMs: number
  codeMs: number
  accessMs: number
  refreshMs: number
}

export interface Lockout {
  maxFailures: number
  windowMs: number
}

export interface AuthConfig {
  /** Public origin of the authorization server, no trailing slash. */
  issuer: string
  /** Canonical resource URL that access tokens are bound to. */
  resource: string
  /** Master secret: session cookies, CSRF tokens, TOTP secret encryption. */
  sessionSecret: string
  /** Origins a redirect_uri may live on. */
  redirectOrigins: string[]
  scopes: ScopeDef[]
  /** What a client that asks for no scope at all gets. */
  defaultScopes: string[]
  lifetimes: Lifetimes
  lockout: Lockout
  google: GoogleConfig
  cookies: CookieNames
  /** Shown in the authenticator app next to the account. */
  totpIssuer: string
  /** RFC 9728 `resource_name`. */
  resourceName: string
  /** Optional policy / terms / documentation URLs for the metadata documents. */
  policyUri: string
  tosUri: string
  serviceDocumentation: string
}

export const DEFAULT_REDIRECT_ORIGINS = [
  'https://chatgpt.com',
  'https://claude.ai',
  'http://localhost',
  'http://127.0.0.1',
]

export const DEFAULT_COOKIES: CookieNames = {
  session: 'c4_auth',
  loginCsrf: 'c4_auth_csrf',
  googleFlow: 'c4_google_flow',
}

export const DEFAULT_LIFETIMES: Lifetimes = {
  sessionMs: 12 * 60 * 60 * 1000,
  codeMs: 60 * 1000,
  accessMs: 60 * 60 * 1000,
  refreshMs: 30 * 24 * 60 * 60 * 1000,
}

export const DEFAULT_LOCKOUT: Lockout = {
  maxFailures: 5,
  windowMs: 15 * 60 * 1000,
}

export const DEFAULT_SCOPES: ScopeDef[] = [
  { name: 'read', description: 'Read your data.' },
  { name: 'write', description: 'Create and change data on your behalf.' },
]

/**
 * The three OpenID Connect scopes. They exist alongside whatever resource
 * scopes the app defines and are never in the default grant: `openid` is only
 * granted when a client asks for it, which is what keeps every existing OAuth
 * client from suddenly receiving an id_token.
 *
 * The descriptions are the sentence a human reads on the consent screen. A
 * theme's `scopeCopy` overrides them.
 */
export const OIDC_SCOPES: ScopeDef[] = [
  { name: 'openid', description: 'Confirm who you are (a stable user id)' },
  { name: 'email', description: 'See your email address' },
  { name: 'profile', description: 'See your name and username' },
]

export const OIDC_SCOPE = 'openid'

/** Names of the environment variables the "not configured" 500 points at. */
export interface ConfigHint {
  issuer: string
  resource: string
  sessionSecret: string
}

export const DEFAULT_CONFIG_HINT: ConfigHint = {
  issuer: 'NUXT_AUTH_ISSUER',
  resource: 'NUXT_AUTH_RESOURCE',
  sessionSecret: 'NUXT_AUTH_SESSION_SECRET',
}

export function parseOrigins(raw: string | undefined | null): string[] {
  const list = (raw ?? '')
    .split(',')
    .map(s => s.trim().replace(/\/+$/, ''))
    .filter(Boolean)
  return list.length ? list : [...DEFAULT_REDIRECT_ORIGINS]
}

/** Comma list → lowercased, trimmed, de-duplicated addresses. */
export function parseAllowedEmails(raw: string | string[] | undefined | null): string[] {
  const parts = Array.isArray(raw) ? raw : String(raw ?? '').split(',')
  const seen = new Set<string>()
  for (const part of parts) {
    const email = String(part ?? '').trim().toLowerCase()
    if (email) seen.add(email)
  }
  return [...seen]
}

export interface GoogleOptions {
  clientId?: string
  clientSecret?: string
  /** Comma list or array. Empty means nobody. */
  allowedEmails?: string | string[]
  /** Test-only: point the OIDC endpoints at a fake Google. Empty means the real one. */
  issuerBase?: string
}

export function buildGoogleConfig(opts: GoogleOptions | undefined | null): GoogleConfig {
  const clientId = String(opts?.clientId || '').trim()
  const clientSecret = String(opts?.clientSecret || '').trim()
  const allowedEmails = parseAllowedEmails(opts?.allowedEmails)
  return {
    clientId,
    clientSecret,
    allowedEmails,
    issuerBase: String(opts?.issuerBase || '').trim().replace(/\/+$/, ''),
    configured: Boolean(clientId && clientSecret && allowedEmails.length),
  }
}

/** Everything `createAuth()` accepts that ends up in AuthConfig. */
export interface AuthConfigOptions {
  issuer: string
  resource: string
  sessionSecret: string
  /** Comma list or array. Falls back to the chatgpt.com / claude.ai / loopback defaults. */
  redirectOrigins?: string | string[]
  scopes?: ScopeDef[]
  defaultScopes?: string[]
  lifetimes?: Partial<Lifetimes>
  lockout?: Partial<Lockout>
  cookies?: Partial<CookieNames>
  totpIssuer?: string
  resourceName?: string
  policyUri?: string
  tosUri?: string
  serviceDocumentation?: string
  google?: GoogleOptions
  /** Env var names to quote in the "auth is not configured" error. */
  configHint?: Partial<ConfigHint>
}

/**
 * Thrown for a missing or unusable configuration. Carries `statusCode` so h3's
 * error handler renders it as a 500 without the package importing h3 here.
 */
export class AuthConfigError extends Error {
  statusCode = 500
  statusMessage: string
  constructor(message: string) {
    super(message)
    this.name = 'AuthConfigError'
    this.statusMessage = message
  }
}

/**
 * Resolve and validate. Throws AuthConfigError naming the missing env var;
 * `createAuth()` calls this lazily so an app with auth switched off still
 * boots.
 */
export function resolveConfig(options: AuthConfigOptions): AuthConfig {
  const hint = { ...DEFAULT_CONFIG_HINT, ...(options.configHint ?? {}) }
  const scopes = options.scopes?.length ? options.scopes : DEFAULT_SCOPES

  const cfg: AuthConfig = {
    issuer: String(options.issuer || '').replace(/\/+$/, ''),
    resource: String(options.resource || '').replace(/\/+$/, ''),
    sessionSecret: String(options.sessionSecret || ''),
    redirectOrigins: Array.isArray(options.redirectOrigins)
      ? parseOrigins(options.redirectOrigins.join(','))
      : parseOrigins(options.redirectOrigins),
    scopes,
    defaultScopes: options.defaultScopes?.length ? [...options.defaultScopes] : scopes.slice(0, 1).map(s => s.name),
    lifetimes: { ...DEFAULT_LIFETIMES, ...(options.lifetimes ?? {}) },
    lockout: { ...DEFAULT_LOCKOUT, ...(options.lockout ?? {}) },
    google: buildGoogleConfig(options.google),
    cookies: { ...DEFAULT_COOKIES, ...(options.cookies ?? {}) },
    totpIssuer: options.totpIssuer || 'C4',
    resourceName: options.resourceName || '',
    policyUri: options.policyUri || '',
    tosUri: options.tosUri || '',
    serviceDocumentation: options.serviceDocumentation || '',
  }

  const missing: string[] = []
  if (!cfg.issuer) missing.push(hint.issuer)
  if (!cfg.resource) missing.push(hint.resource)
  if (!cfg.sessionSecret) missing.push(hint.sessionSecret)
  if (missing.length) {
    throw new AuthConfigError(`auth is not configured: set ${missing.join(', ')}`)
  }

  // This one secret is the HKDF root for TOTP encryption and CSRF signing.
  if (cfg.sessionSecret.length < 32) {
    throw new AuthConfigError(
      `auth is not configured: ${hint.sessionSecret} must be at least 32 characters (openssl rand -hex 32)`,
    )
  }

  return cfg
}

/** Resource scopes plus the OIDC three, in that order. */
export function allScopes(cfg: AuthConfig): ScopeDef[] {
  const names = new Set(cfg.scopes.map(s => s.name))
  return [...cfg.scopes, ...OIDC_SCOPES.filter(s => !names.has(s.name))]
}

export function scopeNames(cfg: AuthConfig): string[] {
  return allScopes(cfg).map(s => s.name)
}

export function scopeDescription(cfg: AuthConfig, name: string): string {
  return allScopes(cfg).find(s => s.name === name)?.description ?? name
}

/** Machine-facing scope descriptions, keyed by name. Handed to the UI as a fallback. */
export function scopeDescriptions(cfg: AuthConfig): Record<string, string> {
  const out: Record<string, string> = {}
  for (const s of allScopes(cfg)) out[s.name] = s.description
  return out
}
