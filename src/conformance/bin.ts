#!/usr/bin/env node
/**
 * `handroll-conform` — run the acceptance test against a running issuer.
 *
 *   handroll-conform --issuer http://127.0.0.1:3009 \
 *                    --resource http://127.0.0.1:3009/mcp \
 *                    --username kc --password ... --totp-secret BASE32
 *
 * Or, with database access, let it make and delete its own throwaway account:
 *
 *   handroll-conform --issuer http://127.0.0.1:3009 --create-user
 */
import process from 'node:process'
import { runConformance } from './index.js'

const USAGE = `handroll-conform — end-to-end acceptance test for a handroll issuer

usage:
  handroll-conform --issuer <url> [options]

options:
  --issuer <url>          public origin of the authorization server (required)
  --resource <url>        canonical resource URL (default: <issuer>/mcp)
  --username <name>       an existing account to sign in as
  --password <pw>         its password
  --totp-secret <base32>  its authenticator secret
  --create-user           instead, make and delete a throwaway smoke-xxxx account
  --db-url <url>          database for --create-user (else HANDROLL_DB_URL / C4_DB_URL / DATABASE_URL)
  --session-secret <s>    the server's session secret, for --create-user
                          (else HANDROLL_SESSION_SECRET / NUXT_AUTH_SESSION_SECRET)
  --schema <name>         schema holding the tables (default: auth)
  --totp-issuer <name>    what the authenticator app shows (default: C4)
  --google-base <url>     also check the "Continue with Google" start route
  --session-cookie <name> name of the session cookie (default: c4_auth)
  --scope <s>             space- or comma-separated scopes to ask for
  --oidc                  force the OpenID Connect section on (default: on when
                          discovery advertises the openid scope). It drives the
                          server with openid-client as a real relying party:
                          id_token, userinfo, prompt, max_age, end_session and
                          key rotation.
  --no-oidc               skip it
  --help                  this

exit code is 0 when every check passes.
`

const argv = process.argv.slice(2)
const values: Record<string, string> = {}
const flags = new Set<string>()
for (let i = 0; i < argv.length; i++) {
  const a = argv[i]
  if (!a.startsWith('--')) continue
  const key = a.replace(/^--/, '')
  const next = argv[i + 1]
  if (next !== undefined && !next.startsWith('--')) {
    values[key] = next
    i++
  }
  else {
    flags.add(key)
  }
}

if (flags.has('help') || values.help !== undefined || !values.issuer) {
  console.log(USAGE)
  process.exit(values.issuer ? 0 : 1)
}

const result = await runConformance({
  issuer: values.issuer,
  resource: values.resource,
  username: values.username,
  password: values.password,
  totpSecret: values['totp-secret'],
  totpIssuer: values['totp-issuer'],
  createUser: flags.has('create-user'),
  dbUrl: values['db-url'],
  sessionSecret: values['session-secret'],
  schema: values.schema,
  googleBase: values['google-base'],
  sessionCookie: values['session-cookie'],
  scopes: values.scope ? values.scope.split(/[\s,]+/).filter(Boolean) : undefined,
  oidc: flags.has('oidc') ? true : (flags.has('no-oidc') ? false : undefined),
})

process.exit(result.passed ? 0 : 1)
