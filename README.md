# handroll

A hand-rolled OAuth 2.1 authorization server and identity layer for a
single-user app. Password + TOTP, or Continue with Google. PKCE, dynamic
client registration, client-id metadata documents, refresh rotation with reuse
detection, and the two discovery documents ChatGPT and Claude read before they
will talk to you.

It was lifted out of a working Nuxt app that ChatGPT and Claude both connect
to, so the parts that are easy to get wrong are the parts that are already
right.

Node 22+. TypeScript. Peer deps: `h3`, and `postgres` if you use the shipped
store.

## Five minutes, from `nuxt init` to a connector

```bash
npm i handroll postgres h3
npx handroll scaffold
```

`scaffold` writes the boilerplate that has to live in your repo because Nitro
finds routes by path:

```
server/auth.ts                                       the wiring (edit this)
server/routes/oauth/{authorize,consent,login,logout,register,revoke,token,whoami}
server/routes/oauth/login/google{,/callback}.get.ts
server/routes/.well-known/oauth-{authorization-server,protected-resource}{,/mcp}.ts
migrations/auth.sql
.env.example
```

Every route file is one line — `export default auth.handlers.token` — and all
the logic stays in the package.

Then:

```bash
cp .env.example .env                    # fill in the three required values
openssl rand -hex 32                    # NUXT_AUTH_SESSION_SECRET
npx handroll migrate                    # or: psql "$DATABASE_URL" -f migrations/auth.sql
npx handroll user create kc             # prints a QR for your authenticator
npm run build && node .output/server/index.mjs
```

Environment:

| env | required | what it is |
| --- | --- | --- |
| `NUXT_AUTH_ISSUER` | yes | public origin of this server, no trailing slash |
| `NUXT_AUTH_RESOURCE` | yes | canonical resource URL tokens are bound to, e.g. `https://…/mcp` |
| `NUXT_AUTH_SESSION_SECRET` | yes | 32+ random bytes; keys cookies, CSRF and the TOTP secret at rest |
| `NUXT_AUTH_REDIRECT_ORIGINS` | no | comma list; defaults to chatgpt.com, claude.ai and loopback |
| `DATABASE_URL` | yes | where the `auth` schema lives |
| `NUXT_AUTH_GOOGLE_CLIENT_ID` / `_SECRET` / `_ALLOWED_EMAILS` | no | all three, or the Google routes are 404 |

Connecting from ChatGPT or Claude: give them `https://your-host/mcp` (or
whatever `NUXT_AUTH_RESOURCE` is). They fetch the protected-resource document,
follow it to the authorization-server document, register themselves, open your
login page, and come back with a code. You approve once on the consent screen.
Nothing else to configure — there is no client id to paste, because dynamic
registration and client-id metadata documents are both on.

Google Cloud Console, if you want the button: OAuth client type "Web
application", one authorized redirect URI, exactly
`https://your-host/oauth/login/google/callback`.

## Three seams

Everything crosses the boundary through exactly three things.

**Store.** One interface, in `handroll`. Every row the auth system reads or
writes goes through it, and nothing in the core imports a database driver.
`handroll/postgres` ships a postgres.js implementation and the migration:

```ts
import { createPostgresStore, migrationSql } from 'handroll/postgres'

const store = createPostgresStore({ urlEnv: 'DATABASE_URL', schema: 'auth' })
await store.migrate()          // idempotent; safe to re-run
migrationSql('identity')       // the same SQL, retargeted at another schema
```

Write your own for SQLite or anything else; the interface is 25 methods and
the semantics that matter are spelled out on each one (`consumeCode` is a
conditional update, `revokeToken` returns false when it was already revoked).

**Config.** One plain object, injected once. No `useRuntimeConfig`, no
`process.env` read anywhere in the package, no module-level singleton:

```ts
import { createAuth } from 'handroll'

export const auth = createAuth(() => ({
  store,
  ui,
  issuer: rc.authIssuer,
  resource: rc.authResource,
  sessionSecret: rc.authSessionSecret,
  scopes: [
    { name: 'app:read', description: 'Read your data.' },
    { name: 'app:write', description: 'Create and change data on your behalf.' },
  ],
  google: { clientId, clientSecret, allowedEmails },
}))
```

The factory form runs on the first request that touches an auth route, not at
bundle-init, so an app that ships with auth switched off still boots. Cookie
names, token lifetimes, lockout thresholds and the redirect-origin allowlist
are all options with sensible defaults.

**The gates.** `createAuth()` returns them bound:

```ts
const ctx = await auth.requireBearer(event, { scopes: ['app:write'] })
const session = await auth.requireSession(event)   // 401 on /api/*, else 302 to login
const maybe = await auth.getSession(event)         // nullable, never throws
```

`requireBearer` is the one that matters for MCP: its 401 carries
`WWW-Authenticate: Bearer resource_metadata="…"`, and that header is the only
thing that starts a connector's discovery. Get it wrong and the client just
says "connection failed".

It also returns `handlers`, a map of plain h3 `EventHandler`s keyed by route:
`authorizationServerMetadata`, `protectedResourceMetadata`, `authorize`,
`consent`, `token`, `register`, `revoke`, `loginPage`, `loginSubmit`,
`logout`, `whoami`, `googleStart`, `googleCallback`.

## The theme

The login, consent and error pages are server-rendered strings: inline CSS, no
framework, no network fonts, and two lines of progressive JavaScript. They have
to work in whatever embedded webview a connector opens.

```ts
import { createUi } from 'handroll/ui'

const ui = createUi({
  brand: 'C4',                       // goes in the square mark
  product: 'Control Center',         // small uppercase line beside it
  tagline: 'Cunic Compound',         // the band's footer
  links: { privacy: '…', terms: '…' },
  scopeCopy: {                       // the sentence a human agrees to
    'app:read': 'Read your cards, artifacts and health data',
    'app:write': 'Create and update cards, comments and artifacts',
  },
  palette: { accent: '#4ECDC4' },    // any of ~20 tokens
  copy: { signIn: { lede: 'One sentence about what this runs.' } },
})
```

`palette` and `copy` are partial overrides; everything unset falls back to the
stock dark theme. Nothing else in the package renders user-facing text.

## Conformance

The end-to-end check list is the acceptance test the connectors effectively
impose. It ships as a library and a bin:

```bash
npx handroll-conform --issuer https://your-host \
                     --resource https://your-host/mcp \
                     --username kc --password … --totp-secret BASE32
```

or, with database access, let it make and delete its own throwaway account:

```bash
npx handroll-conform --issuer http://127.0.0.1:3009 --create-user
```

94 checks: discovery in all four well-known spellings, CORS preflight, dynamic
registration and an off-allowlist refusal, login with a TOTP code, an unknown
scope, a forged redirect_uri, consent, code exchange, code replay burning the
token family, refresh rotation, refresh reuse burning the family, revocation,
three PKCE failures, the bearer rejection shape, and the 401 challenge on the
resource itself. `--google-base` adds the federated start route.

```ts
import { runConformance } from 'handroll/conformance'
const { checks, passed } = await runConformance({ issuer, resource, createUser: true })
```

## The CLI

```
handroll user create <username>          make the account, print the TOTP QR
handroll user set-password <username>    change it, revoke live sessions
handroll user reset-totp <username>      new authenticator secret
handroll user disable <username>         disable, revoke sessions and tokens
handroll user delete <username>          remove the account and its login history
handroll migrate                         apply the schema (idempotent)
handroll scaffold                        write the route files and wiring
```

Passwords come from the tty, or from stdin with `--password-stdin`. The
enrolment prints a scannable QR when `qrencode` is installed.

## Shape of the thing

- One user. No signup route — the CLI is the only way an account exists.
- Login is one POST: username + password + TOTP. There is no "password
  accepted, now show me the 2FA box" state to attack, and a wrong password and
  a wrong code are indistinguishable from outside. Five failures per username
  or IP in 15 minutes locks the door for the rest of the window.
- Public clients only. PKCE S256 is mandatory; no client secret is ever issued.
- The database stores sha256 of every session token, code and access/refresh
  token. The plaintext lives in exactly one HTTP response.
- Replaying an authorization code or a rotated refresh token revokes the whole
  token family, on the assumption that a replay means a theft.
- `auth.auth_events` is the audit trail. It never holds a token or a password.
- Google replaces the "prove you are you" step and nothing else. The id_token's
  signature is checked against Google's JWKS *before* any claim in it is read;
  then iss / aud / exp / nonce, then `email_verified`, then the allowlist. The
  address does not pick the account — Google's `sub` does.

## What this is not

- **Not multi-tenant.** One human, one account, one consent table. The Google
  auto-link rule is literally "if there is exactly one non-disabled user, it is
  them". Adding tenants is not a config change.
- **No JWTs, by design.** Access tokens are opaque random strings; validating
  one is a database lookup. That is what makes revocation instant and reuse
  detection possible. If you need stateless validation across a fleet, you want
  a different thing.
- **Not an OIDC provider.** It speaks OAuth 2.1 to clients: no `id_token`, no
  UserInfo endpoint, no `openid` scope. It is an OIDC *client* of Google for
  one step of login, which is the opposite direction.
- **No admin UI, no password reset email, no account recovery.** The CLI and a
  database are the admin surface. Lose the TOTP secret and you run
  `handroll user reset-totp`.
- **No rate limiting worth the name.** The lockout window and the registration
  budget stop a table filling with junk; they are not a defence against someone
  who wants to be a nuisance. Put it behind something that is.
