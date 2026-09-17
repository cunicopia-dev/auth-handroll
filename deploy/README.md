# Deploy handroll

One container, one Postgres, one port. handroll speaks plain http and expects
something in front of it to hold the certificate; everything else it needs is
in the environment.

## Five minutes

```bash
cd deploy
cp .env.example .env
openssl rand -hex 32          # HANDROLL_SESSION_SECRET
openssl rand -hex 24          # POSTGRES_PASSWORD
$EDITOR .env                  # set those two and HANDROLL_ISSUER

docker compose up -d
docker compose exec handroll handroll user create kc
```

`user create` prints a QR code (and the base32 secret underneath it) once.
Scan it into your authenticator before you close the terminal — it is not
shown again, and `handroll user reset-totp kc` is the only way back.

There is no signup route, on purpose. A single-user authorization server that
lets anyone make an account is not a single-user authorization server.
Accounts come from `handroll user create`, or from a Google address you listed
in `HANDROLL_GOOGLE_ALLOWED_EMAILS`.

Then put TLS in front of it.

**Caddy** — two lines in a Caddyfile, and Caddy gets the certificate itself:

```caddy
auth.example.com {
	reverse_proxy 127.0.0.1:8788
}
```

**Tailscale** — one line, if the only people who need it are on your tailnet:

```bash
tailscale serve --bg 8788
```

Both set `X-Forwarded-Proto` and `X-Forwarded-For`, so keep
`HANDROLL_TRUST_PROXY=1` in `.env`. Without it handroll believes it is
speaking http, the session cookie goes out without its `Secure` flag, and
every request looks like it came from the proxy — so the login rate limiter
counts the whole internet as one client. With it set and *no* proxy in front,
the opposite is true: anyone can claim any IP and any scheme by sending the
header. Set it when something you run terminates TLS, and never otherwise.

## Prove it

```bash
docker compose exec handroll handroll-conform \
  --issuer https://auth.example.com \
  --resource https://auth.example.com/mcp \
  --create-user
```

It makes a throwaway account, drives the whole flow the way ChatGPT does —
discovery in both spellings, dynamic registration, login with a TOTP code,
consent, code exchange, refresh rotation, reuse detection, revocation, the
401 challenge on the resource, then the entire OpenID Connect suite with
`openid-client` holding the client end — and deletes the account on the way
out. 230 checks. Exit code 0 means a connector will work.

A quicker pulse, no account needed:

```bash
curl -s https://auth.example.com/healthz
curl -s https://auth.example.com/.well-known/oauth-protected-resource | jq
```

`/healthz` is 200 only when Postgres answered, which is what the container's
`HEALTHCHECK` asks and what a load balancer should ask too.

## Point something at it

**ChatGPT / Claude** — give the connector `https://auth.example.com/mcp` (or
whatever `HANDROLL_RESOURCE` says). It reads the protected-resource document,
follows it to the authorization server, registers itself, and opens the login
page. Nothing to configure on this side: `chatgpt.com` and `claude.ai` are
already allowed redirect origins.

**A Nuxt / Next / anything app** — handroll is a normal OpenID Provider. Point
any OIDC library at `https://auth.example.com/.well-known/openid-configuration`
and register the app with dynamic registration, or a client-id metadata
document. The relying-party recipe is in the root README.

## What `HANDROLL_RESOURCE` changes

Set it, and handroll serves the RFC 9728 protected-resource document, serves
the path-suffixed spelling of every discovery document
(`/.well-known/openid-configuration/mcp` as well as the bare one, because
clients disagree about which to try), binds every access token to that URL,
and answers that path itself with a 401 carrying the discovery pointer.

That last one is a stub. It returns the token's own claims and nothing else —
enough to prove the whole chain end to end before your application exists, not
an application. When you have one, put it on that path instead and use
handroll's `requireBearer` gate; the metadata does not change.

Leave `HANDROLL_RESOURCE` empty to run a pure authorization server and OpenID
Provider, with tokens bound to the issuer.

## Running it without compose

The image takes its whole configuration from the environment:

```bash
docker run -d --name handroll -p 127.0.0.1:8788:8788 --env-file .env handroll:latest
docker exec -it handroll handroll user create kc
```

`handroll serve --check` validates the configuration and the database and
exits, without listening — a useful first line in a deploy script:

```bash
docker run --rm --env-file .env handroll:latest handroll serve --check
```

Every variable is listed by `handroll serve --help`, and in the root README.

## Upgrading

```bash
docker compose pull && docker compose up -d
```

The schema migration is idempotent and runs at boot. Set
`HANDROLL_SKIP_MIGRATE=1` if you would rather apply `migrations/auth.sql`
yourself.

## Backups

Everything is in Postgres: accounts, TOTP secrets, sessions, clients,
consents, tokens, and the id_token signing keys. `pg_dump` the database and
you have the whole authorization server.

The private halves of the signing keys are encrypted at rest with
`HANDROLL_SESSION_SECRET`, so a dump alone cannot sign tokens — and a dump
restored without that secret cannot either. Back the secret up separately, and
treat changing it as signing everyone out and voiding every TOTP enrolment.
