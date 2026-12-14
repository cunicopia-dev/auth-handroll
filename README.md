# auth-handroll

A hand-rolled OAuth 2.1 authorization server, OpenID Provider and identity
layer for a single-user app. Password + TOTP, or Continue with Google. PKCE,
dynamic client registration, client-id metadata documents, refresh rotation
with reuse detection, signed id_tokens with rotating ES256 keys, and the three
discovery documents ChatGPT, Claude and any OIDC library read before they will
talk to you.

It was lifted out of a working Nuxt app that ChatGPT and Claude both connect
to, so the parts that are easy to get wrong are the parts that are already
right.

Run it as a container in front of your own Postgres, or embed it in a
Nuxt/Nitro app. Same endpoints either way.

Node 22+. TypeScript. Peer deps: `h3`, and `postgres` if you use the shipped
store.

## Two ways to run it

**Run it standalone** — one process, one container, Postgres behind it.
`handroll serve` mounts every route at its canonical path, and that is the
whole deployment.

**Embed it in a Nuxt/Nitro app** — `handroll scaffold` writes one-line route
files into your repo and the logic stays in the package. Use this when the
thing being protected is the same app that does the protecting.

Both serve the same endpoints, issue the same tokens, and read the same
database. The RP recipe below and the MCP-resource note apply to both.

## Standalone, in five minutes

```bash
git clone … handroll && cd handroll/deploy
cp .env.example .env            # set HANDROLL_ISSUER, the secret, the db password
docker compose up -d
docker compose exec handroll handroll user create kc     # prints a QR, once
```

Put any TLS terminator in front of it — two lines of Caddyfile, or
`tailscale serve --bg 8788` — keep `HANDROLL_TRUST_PROXY=1`, and point
ChatGPT, Claude or an OIDC library at the issuer. The whole path, including
what breaks without the proxy header, is in [deploy/README.md](deploy/README.md).

Without Docker it is the same thing with the environment set by hand:

```bash
npm i && npm run build
export HANDROLL_ISSUER=https://auth.example.com
export HANDROLL_SESSION_SECRET=$(openssl rand -hex 32)
export HANDROLL_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/app
npx handroll serve --check      # config + database, no listener
npx handroll serve
```

`serve` validates every variable before it opens the socket, applies the
schema migration, makes the id_token signing key if there is not one, prints
its route table, and drains on SIGTERM.

There is no signup route. Accounts come from `handroll user create <name>`
against the same database, or from a Google address listed in
`HANDROLL_GOOGLE_ALLOWED_EMAILS`.

### Environment

| env | required | what it is |
| --- | --- | --- |
| `HANDROLL_ISSUER` | yes | public origin of this server, no trailing slash. https, except on loopback |
| `HANDROLL_SESSION_SECRET` | yes | 32+ random bytes; keys cookies, CSRF and the TOTP secret at rest |
| `HANDROLL_DATABASE_URL` | yes | `postgres://…` (`HANDROLL_DB_URL` and `DATABASE_URL` also accepted) |
| `HANDROLL_RESOURCE` | no | canonical resource URL tokens are bound to, e.g. `https://…/mcp`. See below |
| `HANDROLL_DB_SCHEMA` | no | schema holding the tables (default `auth`) |
| `HANDROLL_REDIRECT_ORIGINS` | no | comma list; defaults to chatgpt.com, claude.ai and loopback |
| `HANDROLL_SCOPES` | no | `name:description,name:description`, or JSON. Defaults to read/write |
| `HANDROLL_SESSION_DAYS` | no | browser session lifetime in days (default 7) |
| `HANDROLL_TRUST_PROXY` | no | `1` to believe X-Forwarded-Proto/-Host/-For. Required behind a TLS terminator |
| `HANDROLL_HOST` | no | bind address (default `0.0.0.0`) |
| `HANDROLL_PORT` | no | port (default `8788`) |
| `HANDROLL_SKIP_MIGRATE` | no | `1` to apply `migrations/auth.sql` yourself |
| `HANDROLL_BRAND` / `_PRODUCT` / `_TAGLINE` / `_ACCENT` | no | what the pages say and how they look |
| `HANDROLL_PRIVACY_URL` / `_TERMS_URL` | no | linked on the pages and published in the metadata |
| `HANDROLL_TOTP_ISSUER` | no | what the authenticator app shows (default: `HANDROLL_PRODUCT`) |
| `HANDROLL_GOOGLE_CLIENT_ID` / `_CLIENT_SECRET` / `_ALLOWED_EMAILS` | no | all three, or the Google routes are 404 |

`handroll serve --help` prints the same table with the reasoning attached.

The same variables serve the admin commands, so one env file covers both:
`handroll user create kc` reads `HANDROLL_DATABASE_URL`,
`HANDROLL_DB_SCHEMA` and `HANDROLL_SESSION_SECRET` from the environment
`serve` was given.

### What the standalone server mounts

```
GET  /healthz                                    200 when the store answered, 503 otherwise
GET  /                                           302 to the login page
ALL  /.well-known/oauth-authorization-server      RFC 8414
ALL  /.well-known/openid-configuration            OIDC Discovery
ALL  /.well-known/oauth-protected-resource        RFC 9728
ALL  /.well-known/…/<resource path>               each document again, path-suffixed
GET  /oauth/authorize          POST /oauth/consent
ALL  /oauth/token              ALL  /oauth/register        ALL /oauth/revoke
GET  /oauth/login              POST /oauth/login           POST /oauth/logout
GET  /oauth/whoami             ALL  /oauth/jwks.json
ALL  /oauth/userinfo           ALL  /oauth/end_session
GET  /oauth/login/google       GET  /oauth/login/google/callback
ALL  <resource path>                             the built-in resource stub
```

The three path-suffixed documents and the last line appear only when
`HANDROLL_RESOURCE` names a path on the issuer's origin. That last route is a
stub: it answers the RFC 9728 401 challenge, a 403 for a token missing the
scopes, and otherwise the token's own claims. It exists so you can prove the
whole chain before your application exists. Put your application on that path
instead when you have one, and gate it with `requireBearer`.

`createServer()` is exported too, if you want the h3 app inside your own
process:

```ts
import { createServer } from 'auth-handroll/server'
import { createPostgresStore } from 'auth-handroll/postgres'

const server = createServer({ store, issuer, resource, sessionSecret, trustProxy: true })
await server.listen({ port: 8788 })
```

## Embedded, from `nuxt init` to a connector

```bash
npm i auth-handroll postgres h3
npx handroll scaffold
```

`scaffold` writes the boilerplate that has to live in your repo because Nitro
finds routes by path:

```
server/auth.ts                                       the wiring (edit this)
server/routes/oauth/{authorize,consent,login,logout,register,revoke,token,whoami}
server/routes/oauth/{jwks.json,userinfo,end_session}
server/routes/oauth/login/google{,/callback}.get.ts
server/routes/.well-known/oauth-{authorization-server,protected-resource}{,/mcp}.ts
server/routes/.well-known/openid-configuration{,/mcp}.ts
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

The embedded form trusts `X-Forwarded-Proto` and `X-Forwarded-For`, because a
Nuxt app has already made that decision at its own ingress. The standalone
server does not, unless `HANDROLL_TRUST_PROXY=1`.

## Connecting a client

Connecting from ChatGPT or Claude: give them `https://your-host/mcp` (or
whatever the resource is). They fetch the protected-resource document,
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
`auth-handroll/postgres` ships a postgres.js implementation and the migration:

```ts
import { createPostgresStore, migrationSql } from 'auth-handroll/postgres'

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
import { createAuth } from 'auth-handroll'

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
`authorizationServerMetadata`, `protectedResourceMetadata`,
`openidConfiguration`, `jwks`, `userinfo`, `endSession`, `authorize`,
`consent`, `token`, `register`, `revoke`, `loginPage`, `loginSubmit`,
`logout`, `whoami`, `googleStart`, `googleCallback`.

## Being an OpenID Provider

OAuth answers "may this client do that". OIDC answers "who is this person",
and it answers in a signed statement the client can read for itself. handroll
does both from the same flow: ask for the `openid` scope and the token
response grows an `id_token`; do not ask, and nothing about the human travels
and the server behaves exactly as it did before.

**What you get.** Three scopes on top of whatever your app defines —
`openid`, `email`, `profile` — each with a sentence on the consent screen a
person can actually read. An ES256-signed id_token carrying `iss`, `sub`,
`aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash` and `sid`, plus `email` /
`email_verified` and `name` / `preferred_username` / `updated_at` when those
scopes were granted. `sub` is the user id and nothing else: it is stable for
the life of the account and it is never the email address. A refresh mints a
fresh id_token saying the same thing about the same session.

**The endpoints.**

| route | what it is |
| --- | --- |
| `/.well-known/openid-configuration` | OpenID Provider metadata, and the `/mcp` spelling too |
| `/oauth/jwks.json` | the public keys, `Cache-Control: public, max-age=300` |
| `/oauth/userinfo` | `GET`/`POST`, bearer with `openid`, the same claims as the id_token |
| `/oauth/end_session` | RP-initiated logout |

`/.well-known/oauth-authorization-server` grew `jwks_uri`,
`userinfo_endpoint` and `end_session_endpoint` at the same time, so the OAuth
document and the OIDC document never disagree about where anything lives.

**Authorization parameters.** `nonce` (stored on the code, replayed into the
id_token), `prompt` (`none` / `login` / `consent`), `max_age`, `login_hint`
(prefills the username field) and `response_mode=query`. `prompt=none` never
renders a page: it redirects with `login_required` or `consent_required`,
which is what makes a silent session check in a hidden iframe work.
`prompt=login` shows the login page even with a live session — and the
`return_to` it comes back to has `prompt=login` stripped, or the login it
forced would demand another one forever. `max_age` is the same thing by
arithmetic: a session older than that is not a session.

**Keys and rotation.** One ES256 key pair, generated on the first request that
needs one. The private half is a PKCS8 PEM sealed with AES-256-GCM under its
own HKDF purpose, so a database dump is not a signing oracle.

```bash
handroll keys list        # kid, alg, created, current / retired
handroll keys rotate      # new current key; the old one keeps verifying
```

A rotation is additive. The outgoing key is marked retired and stays in the
JWKS for 24 hours — longer than an id_token lives — so everything already in
flight keeps verifying while everything new is signed by the new key. Nothing
restarts.

**Confidential vs public clients.** Public is still the default and still the
right answer for ChatGPT, Claude and anything running in a browser: PKCE is
the credential and no secret exists to leak. A server-side relying party whose
framework expects a secret can register for one:

```jsonc
POST /oauth/register
{
  "client_name": "my-nuxt-app",
  "redirect_uris": ["https://app.example/auth/callback"],
  "post_logout_redirect_uris": ["https://app.example/"],
  "token_endpoint_auth_method": "client_secret_basic"   // or client_secret_post
}
// 201 → { "client_id": "dcr_…", "client_secret": "c4cs_…", "client_secret_expires_at": 0, … }
```

The secret is in that response and nowhere else; the row keeps sha256 of it.
From then on the client **must** authenticate at `/oauth/token` and
`/oauth/revoke` by the method it registered, and a client registered as public
that turns up with a secret is refused — the only thing that produces that
request is a confusion worth stopping. Failures are `401 invalid_client`, with
`WWW-Authenticate: Basic realm="oauth"` when the client tried the header.

**Claims without Google.** `email` and `name` are columns on the user row, set
from the CLI:

```bash
handroll user set-email kc kc@example.com
handroll user set-name kc "Ada"
```

`email_verified` is only ever `true` for an address a provider vouched for. An
address you typed in yourself is claimed, and claimed as unverified, because
that is what it is.

## Sign in with your app: the relying-party recipe

A Nuxt app that wants "Sign in with C4" is an OIDC relying party, and
`openid-client` is the whole client end. Register once, keep the secret in the
environment, and the flow is four functions.

```ts
// server/utils/oidc.ts
import * as client from 'openid-client'

let config: client.Configuration | null = null
export async function oidc() {
  if (!config) {
    config = await client.discovery(
      new URL(process.env.OIDC_ISSUER!),       // https://your-handroll-host
      process.env.OIDC_CLIENT_ID!,
      { client_secret: process.env.OIDC_CLIENT_SECRET! },
      client.ClientSecretBasic(process.env.OIDC_CLIENT_SECRET!),
    )
  }
  return config
}
```

```ts
// server/routes/auth/login.get.ts — start
export default defineEventHandler(async (event) => {
  const config = await oidc()
  const verifier = client.randomPKCECodeVerifier()
  const state = client.randomState()
  const nonce = client.randomNonce()

  // PKCE verifier, state and nonce have to survive the round trip and must
  // not be readable by the page. A short-lived httpOnly cookie is enough.
  setCookie(event, 'oidc', seal({ verifier, state, nonce }), {
    httpOnly: true, sameSite: 'lax', maxAge: 600, path: '/auth',
  })

  return sendRedirect(event, client.buildAuthorizationUrl(config, {
    redirect_uri: `${process.env.PUBLIC_ORIGIN}/auth/callback`,
    scope: 'openid email profile',
    code_challenge: await client.calculatePKCECodeChallenge(verifier),
    code_challenge_method: 'S256',
    state,
    nonce,
  }).href, 302)
})
```

```ts
// server/routes/auth/callback.get.ts — finish
export default defineEventHandler(async (event) => {
  const config = await oidc()
  const flow = open(getCookie(event, 'oidc'))          // and delete it: single use
  deleteCookie(event, 'oidc', { path: '/auth' })
  if (!flow) throw createError({ statusCode: 400, statusMessage: 'sign-in expired' })

  // This one call checks the signature against the JWKS, then iss, aud, exp,
  // nonce and at_hash. Nothing below runs on an unverified claim.
  const tokens = await client.authorizationCodeGrant(config, getRequestURL(event), {
    pkceCodeVerifier: flow.verifier,
    expectedState: flow.state,
    expectedNonce: flow.nonce,
    idTokenExpected: true,
  })

  const claims = tokens.claims()!
  // `sub` is the account. Never key your users table on the email — it can
  // change, and the provider says so in the same breath.
  await upsertUser({ sub: claims.sub, email: claims.email, name: claims.name })
  await startSession(event, claims.sub, { refreshToken: tokens.refresh_token })

  return sendRedirect(event, '/', 302)
})
```

Logging out is `client.buildEndSessionUrl(config, { id_token_hint, post_logout_redirect_uri, state })`
— and the `post_logout_redirect_uri` has to be one you registered, or the
browser lands on the provider's "signed out" page instead of coming home.
`client.fetchUserInfo(config, accessToken, claims.sub)` re-reads the claims
later; `client.refreshTokenGrant(config, refreshToken)` gets a new access
token and a new id_token.

Three things that are easy to get wrong and silent when you do: the verifier,
state and nonce must be per-request and server-side (a hidden form field is
not a defence); the callback must delete that cookie whatever happens, because
a replayable flow cookie is a replayable login; and `sub`, not `email`, is the
identity.

Prove it end to end with `npx handroll-conform --issuer … --oidc`, which runs
this exact recipe against your server with `openid-client` holding the client
end.

## The theme

The login, consent and error pages are server-rendered strings: inline CSS, no
framework, no network fonts, and two lines of progressive JavaScript. They have
to work in whatever embedded webview a connector opens.

```ts
import { createUi } from 'auth-handroll/ui'

const ui = createUi({
  brand: 'C4',                       // goes in the square mark
  product: 'Control Center',         // small uppercase line beside it
  tagline: 'Example Co',         // the band's footer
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

Run it against a standalone deployment and it is the deployment's acceptance
test too: 230 checks end to end, including the 401 challenge on the built-in
resource.

The OAuth section is 94 checks: discovery in all four well-known spellings,
CORS preflight, dynamic registration and an off-allowlist refusal, login with
a TOTP code, an unknown scope, a forged redirect_uri, consent, code exchange,
code replay burning the token family, refresh rotation, refresh reuse burning
the family, revocation, three PKCE failures, the bearer rejection shape, and
the 401 challenge on the resource itself. `--google-base` adds the federated
start route.

The OIDC section runs automatically when discovery advertises `openid`
(`--oidc` forces it, `--no-oidc` skips it). It registers itself as a
confidential relying party and then uses **openid-client** as the client — so
the id_token is validated by a library that has never seen this codebase:
discovery, PKCE, nonce, the callback, the token exchange, claim-by-claim
assertions, userinfo agreeing with the id_token, a refresh minting a fresh
one, `prompt=none` / `prompt=consent` / `prompt=login`, `max_age` forcing a
re-login, `end_session` with an `id_token_hint`, a key rotation after which
new tokens use the new key and old tokens still verify, and the four ways
client authentication can be wrong. It signs in several times, and a TOTP step
is single use, so it waits for the clock: budget two or three minutes.

```ts
import { runConformance } from 'auth-handroll/conformance'
const { checks, passed } = await runConformance({ issuer, resource, createUser: true })
```

## The CLI

```
handroll user create <username>          make the account, print the TOTP QR
handroll user set-password <username>    change it, revoke live sessions
handroll user set-email <username> <e>   the address the id_token's email claim carries
handroll user set-name <username> <n>    the name the id_token's name claim carries
handroll user reset-totp <username>      new authenticator secret
handroll user disable <username>         disable, revoke sessions and tokens
handroll user delete <username>          remove the account and its login history
handroll keys list                       the id_token signing keys and their state
handroll keys rotate                     new signing key; the old one verifies for 24h
handroll migrate                         apply the schema (idempotent)
handroll serve                           run the standalone server (config from the environment)
handroll serve --check                   validate the config and the database, then exit 0/1
handroll scaffold                        write the route files and wiring
```

Passwords come from the tty, or from stdin with `--password-stdin`. The
enrolment prints a scannable QR when `qrencode` is installed.

## Shape of the thing

- One user. No signup route — the CLI is the only way an account exists, in
  both the embedded and the standalone form.
- Login is one POST: username + password + TOTP. There is no "password
  accepted, now show me the 2FA box" state to attack, and a wrong password and
  a wrong code are indistinguishable from outside. Five failures per username
  or IP in 15 minutes locks the door for the rest of the window.
- PKCE S256 is mandatory for everybody. Public clients are the default and
  need no secret; a client that asks to be confidential gets one at
  registration, in that response and nowhere else, and has to present it from
  then on.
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
- **No JWT access tokens, by design.** The id_token is a signed JWT because it
  is meant to be read. Access tokens are not: they are opaque random strings
  and validating one is a database lookup. That is what makes revocation
  instant and reuse detection possible, and nothing here ever accepts an
  id_token as authorization. If you need stateless validation across a fleet,
  you want a different thing.
- **An OpenID Provider, but a one-person one.** There is one `sub`, because
  there is one account. No `acr`/`amr`, no request objects, no `claims`
  parameter, no front- or back-channel logout, no pairwise subjects, no
  refresh of the id_token outside the two grants. Discovery says `false` to
  every one of those rather than accepting a parameter it then ignores.
- **No admin UI, no password reset email, no account recovery.** The CLI and a
  database are the admin surface. Lose the TOTP secret and you run
  `handroll user reset-totp`.
- **No rate limiting worth the name.** The lockout window and the registration
  budget stop a table filling with junk; they are not a defence against someone
  who wants to be a nuisance. Put it behind something that is.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
If you build on auth-handroll, keep the NOTICE with your copy.
