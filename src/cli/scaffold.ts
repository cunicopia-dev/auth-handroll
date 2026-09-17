/**
 * `handroll scaffold` — write the thin wiring into a Nuxt/Nitro project.
 *
 * Everything it writes is boilerplate that cannot live in the package: the
 * route files Nitro discovers by path, the one module that knows where the
 * config values come from, the migration, and an .env.example. The logic all
 * stays in handroll.
 *
 * Existing files are left alone unless `force` is set, so re-running it after
 * an upgrade only fills in what is missing.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))

export interface ScaffoldOptions {
  /** Project root. Defaults to the current working directory. */
  dir?: string
  /** Overwrite files that already exist. */
  force?: boolean
  /** Write the two "Continue with Google" routes. Default true. */
  google?: boolean
  /** Where server/auth.ts and the routes go. Default 'server'. */
  serverDir?: string
}

export interface ScaffoldResult {
  root: string
  written: string[]
  skipped: string[]
}

const AUTH_MODULE = `/**
 * handroll wiring — the one module that knows where the config values come
 * from. Everything else in the app imports from here.
 *
 * The factory form of createAuth() keeps useRuntimeConfig() out of bundle-init
 * time: it runs on the first request that touches an auth route.
 */
import { createAuth } from 'auth-handroll'
import { createPostgresStore } from 'auth-handroll/postgres'
import { createUi } from 'auth-handroll/ui'

const store = createPostgresStore({ urlEnv: 'DATABASE_URL' })

const ui = createUi({
  brand: 'APP',
  product: 'Console',
  tagline: 'Your Company',
  links: {
    privacy: 'https://example.com/privacy',
    terms: 'https://example.com/terms',
  },
  scopeCopy: {
    'app:read': 'Read your data',
    'app:write': 'Create and update your data',
    // openid / email / profile already read as plain English; override here if
    // your app wants to say it differently.
  },
})

export const auth = createAuth(() => {
  const rc = useRuntimeConfig() as Record<string, any>
  return {
    store,
    ui,
    issuer: String(rc.authIssuer || ''),
    resource: String(rc.authResource || ''),
    sessionSecret: String(rc.authSessionSecret || ''),
    redirectOrigins: String(rc.authRedirectOrigins || ''),
    scopes: [
      { name: 'app:read', description: 'Read your data.' },
      { name: 'app:write', description: 'Create and change data on your behalf.' },
    ],
    resourceName: 'APP',
    policyUri: 'https://example.com/privacy',
    tosUri: 'https://example.com/terms',
    google: {
      clientId: String(rc.authGoogleClientId || ''),
      clientSecret: String(rc.authGoogleClientSecret || ''),
      allowedEmails: String(rc.authGoogleAllowedEmails || ''),
      issuerBase: String(rc.authGoogleIssuerBase || ''),
    },
  }
})

export const requireBearer = auth.requireBearer
export const requireSession = auth.requireSession
export const getSession = auth.getSession
export const readSession = auth.readSession
`

const ENV_EXAMPLE = `# handroll
# Public origin of this authorization server. No trailing slash.
NUXT_AUTH_ISSUER=https://example.com
# Canonical resource URL that access tokens are bound to.
NUXT_AUTH_RESOURCE=https://example.com/mcp
# 32+ random bytes: openssl rand -hex 32
# Keys session cookies, CSRF tokens and the TOTP secret at rest. Changing it
# invalidates every TOTP enrolment.
NUXT_AUTH_SESSION_SECRET=
# Comma list of redirect-URI origins. Defaults to chatgpt.com, claude.ai and loopback.
NUXT_AUTH_REDIRECT_ORIGINS=https://chatgpt.com,https://claude.ai,http://localhost,http://127.0.0.1

# Postgres holding the auth schema.
DATABASE_URL=postgres://user:pass@127.0.0.1:5432/app

# "Continue with Google" — optional. All three must be set before the button
# appears and the routes answer; otherwise they are 404.
NUXT_AUTH_GOOGLE_CLIENT_ID=
NUXT_AUTH_GOOGLE_CLIENT_SECRET=
NUXT_AUTH_GOOGLE_ALLOWED_EMAILS=
`

/** `import { auth } from '<up>auth'` for a route `depth` levels under server/. */
function route(depth: number, handler: string): string {
  const up = '../'.repeat(depth)
  return `import { auth } from '${up}auth'\n\nexport default auth.handlers.${handler}\n`
}

function files(opts: ScaffoldOptions): Record<string, string> {
  const server = opts.serverDir ?? 'server'
  const out: Record<string, string> = {
    [`${server}/auth.ts`]: AUTH_MODULE,

    [`${server}/routes/oauth/authorize.get.ts`]: route(2, 'authorize'),
    [`${server}/routes/oauth/consent.post.ts`]: route(2, 'consent'),
    [`${server}/routes/oauth/login.get.ts`]: route(2, 'loginPage'),
    [`${server}/routes/oauth/login.post.ts`]: route(2, 'loginSubmit'),
    [`${server}/routes/oauth/logout.post.ts`]: route(2, 'logout'),
    [`${server}/routes/oauth/register.ts`]: route(2, 'register'),
    [`${server}/routes/oauth/revoke.ts`]: route(2, 'revoke'),
    [`${server}/routes/oauth/token.ts`]: route(2, 'token'),
    [`${server}/routes/oauth/whoami.get.ts`]: route(2, 'whoami'),

    // OpenID Connect. jwks.json keeps its extension in the path, and userinfo
    // and end_session answer both GET and POST, so neither carries a method
    // suffix in the filename.
    [`${server}/routes/oauth/jwks.json.get.ts`]: route(2, 'jwks'),
    [`${server}/routes/oauth/userinfo.ts`]: route(2, 'userinfo'),
    [`${server}/routes/oauth/end_session.ts`]: route(2, 'endSession'),

    // Both spellings of both documents: clients differ on whether they append
    // the resource path to the well-known prefix, and a 404 on the one a client
    // tries first reads as "no OAuth here".
    [`${server}/routes/.well-known/oauth-authorization-server.ts`]: route(2, 'authorizationServerMetadata'),
    [`${server}/routes/.well-known/oauth-authorization-server/mcp.ts`]: route(3, 'authorizationServerMetadata'),
    [`${server}/routes/.well-known/oauth-protected-resource.ts`]: route(2, 'protectedResourceMetadata'),
    [`${server}/routes/.well-known/oauth-protected-resource/mcp.ts`]: route(3, 'protectedResourceMetadata'),
    [`${server}/routes/.well-known/openid-configuration.ts`]: route(2, 'openidConfiguration'),
    [`${server}/routes/.well-known/openid-configuration/mcp.ts`]: route(3, 'openidConfiguration'),

    'migrations/auth.sql': readFileSync(join(HERE, '..', '..', 'migrations', 'auth.sql'), 'utf8'),
    '.env.example': ENV_EXAMPLE,
  }

  if (opts.google !== false) {
    out[`${server}/routes/oauth/login/google.get.ts`] = route(3, 'googleStart')
    out[`${server}/routes/oauth/login/google/callback.get.ts`] = route(4, 'googleCallback')
  }

  return out
}

/** The paths scaffold() would write, in order. Used by the tests and --dry-run. */
export function scaffoldFiles(opts: ScaffoldOptions = {}): string[] {
  return Object.keys(files(opts))
}

export function scaffold(opts: ScaffoldOptions = {}): ScaffoldResult {
  const root = resolve(opts.dir ?? process.cwd())
  const written: string[] = []
  const skipped: string[] = []

  for (const [rel, body] of Object.entries(files(opts))) {
    const target = join(root, rel)
    if (existsSync(target) && !opts.force) {
      skipped.push(rel)
      continue
    }
    mkdirSync(dirname(target), { recursive: true })
    writeFileSync(target, body, 'utf8')
    written.push(rel)
  }

  return { root, written, skipped }
}
