/**
 * The `handroll` CLI, as a library. `bin.js` is a thin wrapper around run().
 *
 *   handroll user create <username>
 *   handroll user set-password <username>
 *   handroll user set-email <username> <email>
 *   handroll user set-name <username> <name...>
 *   handroll user reset-totp <username>
 *   handroll user disable <username>
 *   handroll user delete <username>
 *   handroll keys list
 *   handroll keys rotate
 *   handroll scaffold [--dir .] [--force] [--no-google]
 *   handroll migrate
 *
 * Password comes from the tty, or from stdin with --password-stdin.
 */
import { spawnSync } from 'node:child_process'
import { createInterface } from 'node:readline'
import process from 'node:process'
import { resolveConfig } from '../config.js'
import { jwksDocument, rotateSigningKey } from '../oidc/keys.js'
import { createPostgresStore } from '../postgres/index.js'
import type { PostgresStore } from '../postgres/index.js'
import {
  createUser, deleteUser, disableUser, findUser, resetTotp, setEmail, setName, setPassword,
} from '../postgres/admin.js'
import type { AdminContext } from '../postgres/admin.js'
import type { AuthRuntime } from '../runtime.js'
import { defaultUi } from '../ui/index.js'
import { scaffold } from './scaffold.js'
import { serve } from './serve.js'

export const USAGE = `handroll — hand-rolled OAuth 2.1 + identity for a single-user app

usage:
  handroll user create <username>          make the account and print its TOTP enrolment
  handroll user set-password <username>    change the password, revoke live sessions
  handroll user set-email <username> <e>   the address the id_token's email claim carries
  handroll user set-name <username> <n>    the name the id_token's name claim carries
  handroll user reset-totp <username>      new authenticator secret
  handroll user disable <username>         disable, revoke sessions and tokens
  handroll user delete <username>          remove the account and its login history
  handroll keys list                       the id_token signing keys and their state
  handroll keys rotate                     new signing key; the old one verifies for 24h
  handroll migrate                         apply the auth schema (idempotent)
  handroll serve                           run the standalone server (config from the environment)
  handroll serve --check                   validate the config and the database, then exit
  handroll scaffold                        write the route files, wiring and .env.example

options:
  --password-stdin        read the password from stdin instead of the tty
  --check                 serve: validate configuration and connectivity without listening
  --db-url <url>          connection string (else HANDROLL_DATABASE_URL / HANDROLL_DB_URL / C4_DB_URL / DATABASE_URL)
  --schema <name>         schema holding the tables (default: auth)
  --totp-issuer <name>    what the authenticator app shows (default: C4)
  --dir <path>            scaffold: project root (default: .)
  --force                 scaffold: overwrite files that already exist
  --no-google             scaffold: leave out the "Continue with Google" routes
  --json                  machine-readable output where it makes sense

environment:
  HANDROLL_DATABASE_URL / HANDROLL_DB_URL / C4_DB_URL / DATABASE_URL
        where the auth schema lives
  HANDROLL_DB_SCHEMA                               schema holding the tables (default: auth)
  HANDROLL_SESSION_SECRET / NUXT_AUTH_SESSION_SECRET
        the same secret the server runs with; it keys the TOTP secret at rest

  \`handroll serve\` reads the whole configuration from the environment.
  \`handroll serve --help\` lists every variable.
`

/** The variables `handroll serve` reads, in the order the docs list them. */
export const SERVE_ENV = `handroll serve — run the standalone OAuth 2.1 + OpenID Connect server

usage:
  handroll serve [--check]

  --check     validate the configuration and the database, print one line, exit 0/1.
              Nothing listens.

required:
  HANDROLL_ISSUER              public origin of this server, no trailing slash. https,
                               except on loopback. Every URL in the discovery documents
                               is built from it, so it must be what clients type.
  HANDROLL_SESSION_SECRET      32+ random bytes: openssl rand -hex 32. Keys session
                               cookies, CSRF tokens and the TOTP secret at rest.
                               Changing it signs everyone out and breaks TOTP enrolments.
  HANDROLL_DATABASE_URL        postgres://user:pass@host:5432/db
                               (HANDROLL_DB_URL and DATABASE_URL are also accepted)

optional:
  HANDROLL_RESOURCE            canonical resource URL access tokens are bound to, e.g.
                               https://auth.example.com/mcp. When set, the protected
                               resource metadata is served, the path-suffixed spelling of
                               each discovery document is served, and that path answers
                               with the RFC 9728 challenge. Unset: tokens are bound to
                               the issuer and no resource routes exist.
  HANDROLL_DB_SCHEMA           schema holding the tables (default: auth)
  HANDROLL_REDIRECT_ORIGINS    comma list of origins a redirect_uri may live on
                               (default: chatgpt.com, claude.ai, localhost, 127.0.0.1)
  HANDROLL_SCOPES              "name:description,name:description", or JSON. Default is
                               handroll's own read/write pair. openid, email and profile
                               are always available on top.
  HANDROLL_SESSION_DAYS        browser session lifetime in days (default: 7)
  HANDROLL_TRUST_PROXY         1 to believe X-Forwarded-Proto/-Host/-For. Required behind
                               a TLS terminator; without it the session cookie loses its
                               Secure flag and every client looks like the proxy.
  HANDROLL_HOST                bind address (default: 0.0.0.0)
  HANDROLL_PORT                port (default: 8788)
  HANDROLL_SKIP_MIGRATE        1 to skip the schema migration at boot

branding:
  HANDROLL_BRAND               2-3 characters for the square mark (default: HR)
  HANDROLL_PRODUCT             small line next to the mark (default: Account)
  HANDROLL_TAGLINE             footer line on the sign-in page (default: the issuer host)
  HANDROLL_PRIVACY_URL         privacy policy, linked and published in the metadata
  HANDROLL_TERMS_URL           terms of service, linked and published in the metadata
  HANDROLL_ACCENT              hex accent colour, e.g. #4ECDC4
  HANDROLL_TOTP_ISSUER         what the authenticator app shows (default: HANDROLL_PRODUCT)

continue with google (all three, or the routes stay 404):
  HANDROLL_GOOGLE_CLIENT_ID
  HANDROLL_GOOGLE_CLIENT_SECRET
  HANDROLL_GOOGLE_ALLOWED_EMAILS   comma list; nobody else may sign in

accounts:
  There is no signup route. Make the account with
    handroll user create <name>
  against the same database, or sign in with an allowed Google address.
`

export interface ParsedArgs {
  positional: string[]
  flags: Set<string>
  values: Record<string, string>
}

const VALUE_FLAGS = new Set(['--db-url', '--schema', '--totp-issuer', '--dir'])

export function parseArgs(argv: string[]): ParsedArgs {
  const positional: string[] = []
  const flags = new Set<string>()
  const values: Record<string, string> = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (VALUE_FLAGS.has(a)) {
      values[a.replace(/^--/, '')] = argv[++i] ?? ''
      continue
    }
    if (a.startsWith('--')) {
      flags.add(a)
      continue
    }
    positional.push(a)
  }
  return { positional, flags, values }
}

export class CliError extends Error {}

function die(message: string): never {
  throw new CliError(message)
}

/**
 * HANDROLL_DATABASE_URL first, so one env file serves both `handroll serve`
 * and `handroll user`: the standalone deployment names it that way, and a
 * `docker compose exec handroll handroll user create kc` inherits it.
 */
export function dbUrl(args: ParsedArgs): string {
  const url = args.values['db-url']
    || process.env.HANDROLL_DATABASE_URL
    || process.env.HANDROLL_DB_URL
    || process.env.C4_DB_URL
    || process.env.DATABASE_URL
  if (!url) die('no database url (pass --db-url, or set HANDROLL_DATABASE_URL / HANDROLL_DB_URL / C4_DB_URL / DATABASE_URL)')
  return url
}

/** The schema flag, falling back to the same variable `serve` reads. */
export function schemaName(args: ParsedArgs): string | undefined {
  return args.values.schema || process.env.HANDROLL_DB_SCHEMA || undefined
}

export function sessionSecret(): string {
  const secret = process.env.HANDROLL_SESSION_SECRET || process.env.NUXT_AUTH_SESSION_SECRET
  if (!secret) die('HANDROLL_SESSION_SECRET (or NUXT_AUTH_SESSION_SECRET) is not set; it keys the TOTP secret at rest')
  return secret
}

async function readPassword(prompt: string, stdinMode: boolean): Promise<string> {
  if (stdinMode) {
    const chunks: Buffer[] = []
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer)
    const value = Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '')
    if (!value) die('no password on stdin')
    return value
  }
  if (!process.stdin.isTTY) die('no tty; pass the password with --password-stdin')

  const rl: any = createInterface({ input: process.stdin, output: process.stdout, terminal: true })
  // Suppress the echo so the password never lands in the scrollback.
  const onData = () => { rl.output.write(`\x1B[2K\r${prompt}`) }
  rl.output.write(prompt)
  rl.input.on('data', onData)
  const value: string = await new Promise(resolve => rl.question('', resolve))
  rl.input.off('data', onData)
  rl.output.write('\n')
  rl.close()
  if (!value) die('empty password')
  return value
}

async function promptTwice(stdinMode: boolean): Promise<string> {
  const first = await readPassword('password: ', stdinMode)
  if (stdinMode) return first
  const second = await readPassword('confirm : ', stdinMode)
  if (first !== second) die('passwords do not match')
  return first
}

function printEnrolment(user: string, base32: string, uri: string, log: (s: string) => void): void {
  log('')
  log(`TOTP enrolment for ${user} — add this to your authenticator now, it is not shown again:`)
  log('')
  // Draw a scannable QR when qrencode is on the box (apt install qrencode).
  try {
    const qr = spawnSync('qrencode', ['-t', 'ANSIUTF8', uri], { encoding: 'utf8' })
    if (qr.status === 0 && qr.stdout) log(qr.stdout)
  }
  catch {
    // no qrencode; the URI below is enough
  }
  log(`  ${uri}`)
  log('')
  log(`  secret (base32): ${base32}`)
  log('')
}

function openStore(args: ParsedArgs): PostgresStore {
  return createPostgresStore({
    url: dbUrl(args),
    schema: schemaName(args),
    options: { max: 2, idle_timeout: 5, connect_timeout: 10, onnotice: () => {} },
  })
}

async function userCommand(args: ParsedArgs, log: (s: string) => void): Promise<void> {
  const sub = args.positional[1]
  const username = (args.positional[2] ?? '').trim().toLowerCase()
  const stdinMode = args.flags.has('--password-stdin')

  if (!sub) die('usage: handroll user <create|set-password|set-email|set-name|reset-totp|disable|delete> <username>')
  if (!username) die(`usage: handroll user ${sub} <username>`)

  const store = openStore(args)
  try {
    const ctx: AdminContext = {
      store,
      sessionSecret: '',
      totpIssuer: args.values['totp-issuer'],
    }

    switch (sub) {
      case 'create': {
        ctx.sessionSecret = sessionSecret()
        if (await findUser(store, username)) die(`user ${username} already exists`)
        const password = await promptTwice(stdinMode)
        const { id, base32, uri } = await createUser(ctx, username, password)
        log(`created ${username} (${id})`)
        printEnrolment(username, base32, uri, log)
        return
      }
      case 'set-password': {
        const user = await findUser(store, username)
        if (!user) die(`no such user: ${username}`)
        const password = await promptTwice(stdinMode)
        const { revokedSessions } = await setPassword(ctx, user, password)
        log(`password updated for ${username}; ${revokedSessions} session(s) revoked`)
        return
      }
      case 'set-email': {
        const user = await findUser(store, username)
        if (!user) die(`no such user: ${username}`)
        const email = (args.positional[3] ?? '').trim()
        if (!email) die(`usage: handroll user set-email ${username} <email>`)
        await setEmail(store, user, email)
        log(`email set for ${username}`)
        return
      }
      case 'set-name': {
        const user = await findUser(store, username)
        if (!user) die(`no such user: ${username}`)
        const name = args.positional.slice(3).join(' ').trim()
        if (!name) die(`usage: handroll user set-name ${username} <name>`)
        await setName(store, user, name)
        log(`name set for ${username}`)
        return
      }
      case 'reset-totp': {
        ctx.sessionSecret = sessionSecret()
        const user = await findUser(store, username)
        if (!user) die(`no such user: ${username}`)
        const { base32, uri } = await resetTotp(ctx, user)
        log(`TOTP reset for ${username}`)
        printEnrolment(username, base32, uri, log)
        return
      }
      case 'disable': {
        const user = await findUser(store, username)
        if (!user) die(`no such user: ${username}`)
        const { sessions, tokens } = await disableUser(store, user)
        log(`disabled ${username}; revoked ${sessions} session(s) and ${tokens} token(s)`)
        return
      }
      case 'delete': {
        const user = await findUser(store, username)
        if (!user) die(`no such user: ${username}`)
        await deleteUser(store, user)
        log(`deleted ${username}`)
        return
      }
      default:
        die(`unknown user command: ${sub}`)
    }
  }
  finally {
    await store.close()
  }
}

/**
 * A runtime with just enough in it to open and seal a signing key. The issuer
 * is never read by the key code — a key is not bound to a URL — so a
 * placeholder is honest here rather than a lie waiting to be believed.
 */
function keyRuntime(store: PostgresStore): AuthRuntime {
  return {
    config: resolveConfig({
      issuer: 'https://handroll.invalid',
      resource: 'https://handroll.invalid/mcp',
      sessionSecret: sessionSecret(),
    }),
    store,
    ui: defaultUi(),
  }
}

async function keysCommand(args: ParsedArgs, log: (s: string) => void): Promise<void> {
  const sub = args.positional[1] ?? 'list'
  const store = openStore(args)
  try {
    if (sub === 'list') {
      const rows = await store.listSigningKeys()
      if (args.flags.has('--json')) {
        log(JSON.stringify(rows.map(r => ({
          kid: r.kid,
          alg: r.alg,
          created_at: r.createdAt,
          retired_at: r.retiredAt,
          is_current: r.isCurrent,
          public_jwk: r.publicJwk,
        })), null, 2))
        return
      }
      if (!rows.length) {
        log('no signing keys yet; the first id_token request makes one')
        return
      }
      for (const r of rows) {
        const state = r.isCurrent ? 'current' : (r.retiredAt ? `retired ${r.retiredAt.toISOString()}` : 'idle')
        log(`${r.kid}  ${r.alg}  created ${r.createdAt.toISOString()}  ${state}`)
      }
      return
    }

    if (sub === 'rotate') {
      const rt = keyRuntime(store)
      const { created, retired } = await rotateSigningKey(rt)
      log(`new signing key ${created.kid} (${created.alg}) is current`)
      for (const kid of retired) log(`  retired ${kid} — still published for 24h so tokens in flight verify`)
      const jwks = await jwksDocument(rt)
      log(`jwks now publishes ${jwks.keys.length} key(s)`)
      return
    }

    die(`unknown keys command: ${sub} (list|rotate)`)
  }
  finally {
    await store.close()
  }
}

export interface RunOptions {
  argv?: string[]
  log?: (s: string) => void
}

/** Returns the process exit code. Throws nothing a caller has to catch. */
export async function run(opts: RunOptions = {}): Promise<number> {
  const argv = opts.argv ?? process.argv.slice(2)
  const log = opts.log ?? ((s: string) => console.log(s))
  const args = parseArgs(argv)
  const command = args.positional[0]

  const wantsHelp = args.flags.has('--help') || args.flags.has('-h')

  // `serve` has enough environment to document that it gets its own page.
  if (command === 'serve' && wantsHelp) {
    log(SERVE_ENV)
    return 0
  }

  if (!command || wantsHelp || command === 'help') {
    log(command === 'help' && args.positional[1] === 'serve' ? SERVE_ENV : USAGE)
    return command ? 0 : 1
  }

  try {
    switch (command) {
      case 'user':
        await userCommand(args, log)
        return 0

      case 'keys':
        await keysCommand(args, log)
        return 0

      case 'migrate': {
        const store = openStore(args)
        try {
          await store.migrate()
          log(`applied the handroll schema (${store.schemaName})`)
        }
        finally {
          await store.close()
        }
        return 0
      }

      case 'serve':
        return await serve({ log, check: args.flags.has('--check') })

      case 'scaffold': {
        const result = scaffold({
          dir: args.values.dir,
          force: args.flags.has('--force'),
          google: !args.flags.has('--no-google'),
        })
        if (args.flags.has('--json')) {
          log(JSON.stringify(result, null, 2))
          return 0
        }
        log(`scaffolded into ${result.root}`)
        for (const f of result.written) log(`  wrote   ${f}`)
        for (const f of result.skipped) log(`  kept    ${f} (already there; --force to overwrite)`)
        log('')
        log('next: fill in .env.example, run `handroll migrate`, then `handroll user create <you>`.')
        return 0
      }

      // Kept so `handroll create kc` still does the obvious thing.
      case 'create':
      case 'set-password':
      case 'set-email':
      case 'set-name':
      case 'reset-totp':
      case 'disable':
      case 'delete':
        await userCommand({ ...args, positional: ['user', ...args.positional] }, log)
        return 0

      default:
        console.error(`error: unknown command: ${command}`)
        console.error(USAGE)
        return 1
    }
  }
  catch (err: any) {
    console.error(`error: ${err?.message ?? err}`)
    return 1
  }
}

export { scaffold, scaffoldFiles } from './scaffold.js'
export type { ScaffoldOptions, ScaffoldResult } from './scaffold.js'

export {
  DEFAULT_HOST,
  DEFAULT_PORT,
  DEFAULT_SESSION_DAYS,
  ServeConfigError,
  loadServeConfig,
  parseScopes,
  serve,
  serverOptions,
  storeFor,
} from './serve.js'
export type { ServeConfig, ServeOptions } from './serve.js'
