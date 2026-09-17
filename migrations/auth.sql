-- handroll: identity layer + OAuth 2.1 authorization server.
--
-- Everything lives in its own `auth` schema so it can be dropped, dumped or
-- moved without touching the rest of the application database. Idempotent on
-- purpose: re-running it is the supported way to apply it.
--
--   psql "$DATABASE_URL" -f migrations/auth.sql
--
-- To put it in a differently named schema, use the exported string instead:
--
--   import { migrationSql } from 'handroll/postgres'
--   migrationSql('identity')
--
-- Secrets are never stored in the clear. Passwords are argon2id hashes, the
-- TOTP secret is AES-256-GCM ciphertext keyed off the session secret, and
-- every session / code / token column named *_hash holds a sha256 of a value
-- that only ever existed in one HTTP response.

CREATE SCHEMA IF NOT EXISTS auth;

-- gen_random_uuid() is core since PG 13, but be explicit for older boxes.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ── identity ──────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS auth.users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username      text UNIQUE NOT NULL,
  password_hash text NOT NULL,
  disabled      boolean NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- One TOTP enrolment per user. last_used_step is the replay guard: a code is
-- only accepted for a step strictly greater than the last one used.
CREATE TABLE IF NOT EXISTS auth.totp (
  user_id        uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  secret_enc     text NOT NULL,
  enrolled_at    timestamptz NOT NULL DEFAULT now(),
  last_used_step bigint
);

CREATE TABLE IF NOT EXISTS auth.sessions (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  token_hash   text UNIQUE NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  last_seen_at timestamptz,
  revoked_at   timestamptz,
  ip           text,
  user_agent   text
);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON auth.sessions (expires_at);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON auth.sessions (user_id);

-- Every attempt, good or bad. The lockout window reads the failures.
CREATE TABLE IF NOT EXISTS auth.login_attempts (
  id       bigserial PRIMARY KEY,
  username text,
  ip       text,
  at       timestamptz NOT NULL DEFAULT now(),
  success  boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS login_attempts_username_at_idx ON auth.login_attempts (username, at);
CREATE INDEX IF NOT EXISTS login_attempts_ip_at_idx ON auth.login_attempts (ip, at);

-- ── oauth ─────────────────────────────────────────────────────────────

-- kind: 'cimd'   client_id is an https URL serving a client metadata document
--       'dcr'    registered through POST /oauth/register (RFC 7591)
--       'static' seeded by hand
CREATE TABLE IF NOT EXISTS auth.oauth_clients (
  client_id                  text PRIMARY KEY,
  kind                       text NOT NULL CHECK (kind IN ('cimd', 'dcr', 'static')),
  name                       text,
  redirect_uris              jsonb NOT NULL DEFAULT '[]'::jsonb,
  token_endpoint_auth_method text NOT NULL DEFAULT 'none',
  metadata                   jsonb NOT NULL DEFAULT '{}'::jsonb,
  fetched_at                 timestamptz,
  created_at                 timestamptz NOT NULL DEFAULT now(),
  disabled                   boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS auth.oauth_consents (
  user_id    uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  client_id  text NOT NULL,
  scopes     jsonb NOT NULL DEFAULT '[]'::jsonb,
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, client_id)
);

-- Authorization codes. 60s life, single use; used_at is set by a conditional
-- UPDATE so two racing redemptions cannot both win.
CREATE TABLE IF NOT EXISTS auth.oauth_codes (
  code_hash             text PRIMARY KEY,
  client_id             text NOT NULL,
  user_id               uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  redirect_uri          text NOT NULL,
  scopes                jsonb NOT NULL DEFAULT '[]'::jsonb,
  code_challenge        text NOT NULL,
  code_challenge_method text NOT NULL,
  resource              text,
  expires_at            timestamptz NOT NULL,
  used_at               timestamptz,
  created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS oauth_codes_expires_at_idx ON auth.oauth_codes (expires_at);

-- Access + refresh tokens. family_id ties every token descended from one
-- authorization code together, so one reuse revokes the whole lineage.
CREATE TABLE IF NOT EXISTS auth.oauth_tokens (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind         text NOT NULL CHECK (kind IN ('access', 'refresh')),
  token_hash   text UNIQUE NOT NULL,
  user_id      uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  client_id    text NOT NULL,
  scopes       jsonb NOT NULL DEFAULT '[]'::jsonb,
  resource     text,
  family_id    uuid NOT NULL,
  parent_id    uuid,
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS oauth_tokens_family_idx ON auth.oauth_tokens (family_id);
CREATE INDEX IF NOT EXISTS oauth_tokens_expires_at_idx ON auth.oauth_tokens (expires_at);
CREATE INDEX IF NOT EXISTS oauth_tokens_user_idx ON auth.oauth_tokens (user_id);
CREATE INDEX IF NOT EXISTS oauth_tokens_client_idx ON auth.oauth_tokens (client_id);

-- Append-only audit trail. Never holds a token, code or password.
CREATE TABLE IF NOT EXISTS auth.auth_events (
  id        bigserial PRIMARY KEY,
  at        timestamptz NOT NULL DEFAULT now(),
  kind      text NOT NULL,
  user_id   uuid,
  client_id text,
  ip        text,
  detail    jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS auth_events_at_idx ON auth.auth_events (at DESC);
CREATE INDEX IF NOT EXISTS auth_events_kind_at_idx ON auth.auth_events (kind, at DESC);

-- ── federated identity ────────────────────────────────────────────────

-- "Continue with Google". One row per (provider, subject) — Google's `sub` is
-- the stable account id; the email can change and is kept only for display and
-- for the allowlist audit trail, never as the join key.
CREATE TABLE IF NOT EXISTS auth.federated_identities (
  provider       text NOT NULL,
  subject        text NOT NULL,
  user_id        uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  email          text,
  email_verified boolean NOT NULL DEFAULT false,
  linked_at      timestamptz NOT NULL DEFAULT now(),
  last_login_at  timestamptz,
  PRIMARY KEY (provider, subject)
);
CREATE INDEX IF NOT EXISTS federated_identities_user_idx ON auth.federated_identities (user_id);

-- ── OpenID Connect ────────────────────────────────────────────────────

-- The keys that sign id_tokens. One row is `is_current` and signs; the rest
-- stay published in the JWKS until 24h after they were retired, so tokens
-- minted just before a rotation still verify.
--
-- private_enc is the PKCS8 PEM sealed with AES-256-GCM under an HKDF purpose
-- of its own, so a database leak is not a signing oracle.
CREATE TABLE IF NOT EXISTS auth.signing_keys (
  kid         text PRIMARY KEY,
  alg         text NOT NULL,
  public_jwk  jsonb NOT NULL DEFAULT '{}'::jsonb,
  private_enc text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  retired_at  timestamptz,
  is_current  boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS signing_keys_current_idx ON auth.signing_keys (is_current) WHERE is_current;

-- Claims the id_token can carry without Google in the picture. Both nullable:
-- an account with neither still gets a working `openid` login, it just has no
-- email or name to hand over.
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS email text;
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS name  text;

-- Confidential clients. Only the sha256 of the secret is ever stored, and a
-- client with no hash is a public client: PKCE is the whole credential.
ALTER TABLE auth.oauth_clients ADD COLUMN IF NOT EXISTS client_secret_hash        text;
ALTER TABLE auth.oauth_clients ADD COLUMN IF NOT EXISTS post_logout_redirect_uris jsonb NOT NULL DEFAULT '[]'::jsonb;

-- What the id_token needs and the access token cannot carry: the nonce the RP
-- chose, when the human actually authenticated, and which browser session did
-- it. They ride the code to the token endpoint and then the token family, so a
-- refresh can mint an id_token that says the same thing.
ALTER TABLE auth.oauth_codes  ADD COLUMN IF NOT EXISTS nonce     text;
ALTER TABLE auth.oauth_codes  ADD COLUMN IF NOT EXISTS auth_time timestamptz;
ALTER TABLE auth.oauth_codes  ADD COLUMN IF NOT EXISTS sid       text;
ALTER TABLE auth.oauth_tokens ADD COLUMN IF NOT EXISTS auth_time timestamptz;
ALTER TABLE auth.oauth_tokens ADD COLUMN IF NOT EXISTS sid       text;
