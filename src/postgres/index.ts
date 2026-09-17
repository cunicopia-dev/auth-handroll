/**
 * The postgres.js Store adapter — the only file in the package that imports a
 * database driver.
 *
 * It owns its own small pool rather than borrowing the host app's, because the
 * auth schema is meant to lift out intact, and the conditional
 * `UPDATE … RETURNING` that single-use codes and TOTP replay protection depend
 * on does not survive most ORM-shaped wrappers.
 *
 * postgres.js gotcha: jsonb values go through sql.json(). A bare JS array is
 * serialised as a Postgres array literal, and JSON.stringify double-encodes
 * into a jsonb string.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import postgres from 'postgres'
import type {
  AuthEvent, AuthUser, ClientKind, ClientRecord, CodeRecord, FederatedIdentity, NewToken,
  SessionRecord, SigningKeyRecord, Store, TokenRecord, TotpRecord,
} from '../store/index.js'

export const DEFAULT_SCHEMA = 'auth'

/** Tables the migration creates, used to retarget the SQL at another schema. */
const TABLES = [
  'users',
  'totp',
  'sessions',
  'login_attempts',
  'oauth_clients',
  'oauth_consents',
  'oauth_codes',
  'oauth_tokens',
  'auth_events',
  'federated_identities',
  'signing_keys',
]

const HERE = dirname(fileURLToPath(import.meta.url))

/** Absolute path to the shipped migration file. */
export function migrationPath(): string {
  // dist/postgres/index.js → the package root → migrations/auth.sql
  return join(HERE, '..', '..', 'migrations', 'auth.sql')
}

let sqlText: string | null = null

/** The migration as it ships, in the `auth` schema. Idempotent; re-run at will. */
export function authSql(): string {
  if (sqlText === null) sqlText = readFileSync(migrationPath(), 'utf8')
  return sqlText
}

function assertSchema(schema: string): string {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(schema)) {
    throw new Error(`handroll: bad schema name ${JSON.stringify(schema)}`)
  }
  return schema
}

/**
 * The migration, retargeted at `schema`. Rewrites the CREATE SCHEMA line and
 * every `auth.<table>` reference, and nothing else — comments mentioning the
 * word "auth" are left alone.
 */
export function migrationSql(schema: string = DEFAULT_SCHEMA): string {
  assertSchema(schema)
  if (schema === DEFAULT_SCHEMA) return authSql()
  const tables = TABLES.join('|')
  return authSql()
    .replace(/CREATE SCHEMA IF NOT EXISTS auth;/, `CREATE SCHEMA IF NOT EXISTS ${schema};`)
    .replace(new RegExp(`\\bauth\\.(${tables})\\b`, 'g'), `${schema}.$1`)
}

export interface PostgresStoreOptions {
  /** Connection string. A function is called on first use, so env can arrive late. */
  url?: string | (() => string | undefined)
  /** Environment variable to read when `url` is absent. */
  urlEnv?: string
  /** Schema holding the tables. Default `auth`. */
  schema?: string
  /** Passed straight to postgres(). Defaults to a small pool. */
  options?: postgres.Options<{}>
  /** Bring your own connection instead. `close()` then does nothing. */
  sql?: postgres.Sql<{}>
}

const asArray = (v: any): string[] => (Array.isArray(v) ? v : [])
const asObject = (v: any): Record<string, any> => (v && typeof v === 'object' && !Array.isArray(v) ? v : {})

function toUser(r: any): AuthUser {
  return {
    id: r.id,
    username: r.username,
    passwordHash: r.password_hash,
    disabled: r.disabled,
    createdAt: r.created_at,
    email: r.email ?? null,
    name: r.name ?? null,
  }
}

function toSession(r: any): SessionRecord {
  return {
    id: r.id,
    userId: r.user_id,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    lastSeenAt: r.last_seen_at,
    revokedAt: r.revoked_at,
    ip: r.ip,
    userAgent: r.user_agent,
  }
}

function toClient(r: any): ClientRecord {
  return {
    clientId: r.client_id,
    kind: r.kind as ClientKind,
    name: r.name,
    redirectUris: asArray(r.redirect_uris),
    tokenEndpointAuthMethod: r.token_endpoint_auth_method,
    clientSecretHash: r.client_secret_hash ?? null,
    postLogoutRedirectUris: asArray(r.post_logout_redirect_uris),
    metadata: asObject(r.metadata),
    fetchedAt: r.fetched_at,
    createdAt: r.created_at,
    disabled: r.disabled,
  }
}

function toCode(r: any): CodeRecord {
  return {
    codeHash: r.code_hash,
    clientId: r.client_id,
    userId: r.user_id,
    redirectUri: r.redirect_uri,
    scopes: asArray(r.scopes),
    codeChallenge: r.code_challenge,
    codeChallengeMethod: r.code_challenge_method,
    resource: r.resource,
    nonce: r.nonce ?? null,
    authTime: r.auth_time ?? null,
    sid: r.sid ?? null,
    expiresAt: r.expires_at,
    usedAt: r.used_at,
    createdAt: r.created_at,
  }
}

function toSigningKey(r: any): SigningKeyRecord {
  return {
    kid: r.kid,
    alg: r.alg,
    publicJwk: asObject(r.public_jwk),
    privateEnc: r.private_enc,
    createdAt: r.created_at,
    retiredAt: r.retired_at,
    isCurrent: r.is_current,
  }
}

function toToken(r: any): TokenRecord {
  return {
    id: r.id,
    kind: r.kind,
    userId: r.user_id,
    clientId: r.client_id,
    scopes: asArray(r.scopes),
    resource: r.resource,
    familyId: r.family_id,
    parentId: r.parent_id,
    authTime: r.auth_time ?? null,
    sid: r.sid ?? null,
    expiresAt: r.expires_at,
    revokedAt: r.revoked_at,
    createdAt: r.created_at,
    lastUsedAt: r.last_used_at,
  }
}

export class PostgresStore implements Store {
  private opts: PostgresStoreOptions
  private schema: string
  private owned: boolean
  private conn: postgres.Sql<{}> | null

  constructor(opts: PostgresStoreOptions = {}) {
    this.opts = opts
    this.schema = assertSchema(opts.schema ?? DEFAULT_SCHEMA)
    this.conn = opts.sql ?? null
    this.owned = !opts.sql
  }

  /** Lazy, so a process that never touches auth never opens a connection. */
  private db(): postgres.Sql<{}> {
    if (!this.conn) {
      const envName = this.opts.urlEnv ?? 'HANDROLL_DB_URL'
      const raw = typeof this.opts.url === 'function' ? this.opts.url() : this.opts.url
      const url = raw ?? process.env[envName] ?? process.env.DATABASE_URL
      if (!url) throw new Error(`${envName} not set (handroll's postgres store needs it)`)
      this.conn = postgres(url, this.opts.options ?? { max: 4, idle_timeout: 30, connect_timeout: 10 })
    }
    return this.conn
  }

  /** `"auth"` as an escaped identifier, for `${s}.users` interpolation. */
  private ns(): any {
    return this.db()(this.schema)
  }

  /** The live connection, for admin scripts that need raw SQL. */
  sql(): postgres.Sql<{}> {
    return this.db()
  }

  /** The schema as an escaped identifier, for `${store.schemaRef()}.users`. */
  schemaRef(): any {
    return this.ns()
  }

  get schemaName(): string {
    return this.schema
  }

  async close(): Promise<void> {
    if (this.conn && this.owned) {
      const c = this.conn
      this.conn = null
      await c.end({ timeout: 5 })
    }
  }

  /** One round trip to the database and back. What /healthz asks. */
  async ping(): Promise<void> {
    await this.db()`SELECT 1`
  }

  /** Apply the migration. Idempotent; safe against a schema that already exists. */
  async migrate(): Promise<void> {
    await this.db().unsafe(migrationSql(this.schema))
  }

  // ── identity ────────────────────────────────────────────────────────

  async getUserByUsername(username: string): Promise<AuthUser | null> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.users WHERE username = ${username}`
    return rows[0] ? toUser(rows[0]) : null
  }

  async getUserById(id: string): Promise<AuthUser | null> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.users WHERE id = ${id}`
    return rows[0] ? toUser(rows[0]) : null
  }

  async getTotp(userId: string): Promise<TotpRecord | null> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.totp WHERE user_id = ${userId}`
    const r = rows[0]
    if (!r) return null
    return {
      userId: r.user_id,
      secretEnc: r.secret_enc,
      enrolledAt: r.enrolled_at,
      lastUsedStep: r.last_used_step === null ? null : Number(r.last_used_step),
    }
  }

  async consumeTotpStep(userId: string, step: number): Promise<boolean> {
    const s = this.db()
    const rows = await s`
      UPDATE ${this.ns()}.totp
         SET last_used_step = ${step}
       WHERE user_id = ${userId}
         AND (last_used_step IS NULL OR last_used_step < ${step})
       RETURNING user_id`
    return rows.length > 0
  }

  async recordLoginAttempt(username: string | null, ip: string | null, success: boolean): Promise<void> {
    const s = this.db()
    await s`
      INSERT INTO ${this.ns()}.login_attempts (username, ip, success)
      VALUES (${username}, ${ip}, ${success})`
  }

  async countRecentFailures(username: string | null, ip: string | null, since: Date): Promise<{ byUsername: number, byIp: number }> {
    const s = this.db()
    const rows = await s`
      SELECT
        count(*) FILTER (WHERE username = ${username}) AS by_username,
        count(*) FILTER (WHERE ip = ${ip}) AS by_ip
      FROM ${this.ns()}.login_attempts
      WHERE success = false AND at > ${since}`
    return {
      byUsername: Number(rows[0]?.by_username ?? 0),
      byIp: Number(rows[0]?.by_ip ?? 0),
    }
  }

  async listActiveUsers(limit: number): Promise<AuthUser[]> {
    const s = this.db()
    const rows = await s`
      SELECT * FROM ${this.ns()}.users
       WHERE disabled = false
       ORDER BY created_at
       LIMIT ${limit}`
    return rows.map(toUser)
  }

  // ── federated identity ──────────────────────────────────────────────

  async getFederatedIdentity(provider: string, subject: string): Promise<FederatedIdentity | null> {
    const s = this.db()
    const rows = await s`
      SELECT * FROM ${this.ns()}.federated_identities
       WHERE provider = ${provider} AND subject = ${subject}`
    const r = rows[0]
    if (!r) return null
    return {
      provider: r.provider,
      subject: r.subject,
      userId: r.user_id,
      email: r.email,
      emailVerified: r.email_verified,
      linkedAt: r.linked_at,
      lastLoginAt: r.last_login_at,
    }
  }

  async listFederatedIdentities(userId: string): Promise<FederatedIdentity[]> {
    const s = this.db()
    const rows = await s`
      SELECT * FROM ${this.ns()}.federated_identities
       WHERE user_id = ${userId}
       ORDER BY linked_at`
    return rows.map(r => ({
      provider: r.provider,
      subject: r.subject,
      userId: r.user_id,
      email: r.email,
      emailVerified: r.email_verified,
      linkedAt: r.linked_at,
      lastLoginAt: r.last_login_at,
    }))
  }

  async upsertFederatedIdentity(row: {
    provider: string
    subject: string
    userId: string
    email: string | null
    emailVerified: boolean
  }): Promise<void> {
    const s = this.db()
    await s`
      INSERT INTO ${this.ns()}.federated_identities
        (provider, subject, user_id, email, email_verified, last_login_at)
      VALUES (${row.provider}, ${row.subject}, ${row.userId}, ${row.email}, ${row.emailVerified}, now())
      ON CONFLICT (provider, subject) DO UPDATE SET
        email = EXCLUDED.email,
        email_verified = EXCLUDED.email_verified,
        last_login_at = now()`
  }

  // ── sessions ────────────────────────────────────────────────────────

  async createSession(row: { userId: string, tokenHash: string, expiresAt: Date, ip: string | null, userAgent: string | null }): Promise<SessionRecord> {
    const s = this.db()
    const rows = await s`
      INSERT INTO ${this.ns()}.sessions (user_id, token_hash, expires_at, ip, user_agent)
      VALUES (${row.userId}, ${row.tokenHash}, ${row.expiresAt}, ${row.ip}, ${row.userAgent})
      RETURNING *`
    return toSession(rows[0])
  }

  async getSessionByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.sessions WHERE token_hash = ${tokenHash}`
    return rows[0] ? toSession(rows[0]) : null
  }

  async touchSession(id: string): Promise<void> {
    const s = this.db()
    await s`UPDATE ${this.ns()}.sessions SET last_seen_at = now() WHERE id = ${id}`
  }

  async revokeSessionByTokenHash(tokenHash: string): Promise<string | null> {
    const s = this.db()
    const rows = await s`
      UPDATE ${this.ns()}.sessions SET revoked_at = now()
       WHERE token_hash = ${tokenHash} AND revoked_at IS NULL
       RETURNING user_id`
    return rows[0]?.user_id ?? null
  }

  // ── clients ─────────────────────────────────────────────────────────

  async getClient(clientId: string): Promise<ClientRecord | null> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.oauth_clients WHERE client_id = ${clientId}`
    return rows[0] ? toClient(rows[0]) : null
  }

  async upsertClient(row: {
    clientId: string
    kind: ClientKind
    name: string | null
    redirectUris: string[]
    tokenEndpointAuthMethod: string
    clientSecretHash?: string | null
    postLogoutRedirectUris?: string[]
    metadata: Record<string, any>
    fetchedAt: Date | null
  }): Promise<ClientRecord> {
    const s = this.db()
    const rows = await s`
      INSERT INTO ${this.ns()}.oauth_clients
        (client_id, kind, name, redirect_uris, token_endpoint_auth_method,
         client_secret_hash, post_logout_redirect_uris, metadata, fetched_at)
      VALUES (
        ${row.clientId}, ${row.kind}, ${row.name},
        ${s.json(row.redirectUris)}, ${row.tokenEndpointAuthMethod},
        ${row.clientSecretHash ?? null}, ${s.json(row.postLogoutRedirectUris ?? [])},
        ${s.json(row.metadata)}, ${row.fetchedAt}
      )
      ON CONFLICT (client_id) DO UPDATE SET
        name = EXCLUDED.name,
        redirect_uris = EXCLUDED.redirect_uris,
        token_endpoint_auth_method = EXCLUDED.token_endpoint_auth_method,
        client_secret_hash = EXCLUDED.client_secret_hash,
        post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris,
        metadata = EXCLUDED.metadata,
        fetched_at = EXCLUDED.fetched_at
      RETURNING *`
    return toClient(rows[0])
  }

  async countRecentRegistrations(ip: string | null, since: Date): Promise<number> {
    const s = this.db()
    const rows = await s`
      SELECT count(*) AS n FROM ${this.ns()}.auth_events
       WHERE kind = 'client_registered' AND ip = ${ip} AND at > ${since}`
    return Number(rows[0]?.n ?? 0)
  }

  // ── consent ─────────────────────────────────────────────────────────

  async getConsent(userId: string, clientId: string): Promise<{ scopes: string[], grantedAt: Date } | null> {
    const s = this.db()
    const rows = await s`
      SELECT scopes, granted_at FROM ${this.ns()}.oauth_consents
       WHERE user_id = ${userId} AND client_id = ${clientId}`
    if (!rows[0]) return null
    return { scopes: asArray(rows[0].scopes), grantedAt: rows[0].granted_at }
  }

  async upsertConsent(userId: string, clientId: string, scopes: string[]): Promise<void> {
    const s = this.db()
    await s`
      INSERT INTO ${this.ns()}.oauth_consents (user_id, client_id, scopes)
      VALUES (${userId}, ${clientId}, ${s.json(scopes)})
      ON CONFLICT (user_id, client_id) DO UPDATE SET
        scopes = EXCLUDED.scopes, granted_at = now()`
  }

  // ── codes ───────────────────────────────────────────────────────────

  async insertCode(row: Omit<CodeRecord, 'usedAt' | 'createdAt'>): Promise<void> {
    const s = this.db()
    await s`
      INSERT INTO ${this.ns()}.oauth_codes
        (code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method,
         resource, nonce, auth_time, sid, expires_at)
      VALUES (
        ${row.codeHash}, ${row.clientId}, ${row.userId}, ${row.redirectUri},
        ${s.json(row.scopes)}, ${row.codeChallenge}, ${row.codeChallengeMethod},
        ${row.resource}, ${row.nonce}, ${row.authTime}, ${row.sid}, ${row.expiresAt}
      )`
  }

  async consumeCode(codeHash: string): Promise<CodeRecord | null> {
    const s = this.db()
    const rows = await s`
      UPDATE ${this.ns()}.oauth_codes SET used_at = now()
       WHERE code_hash = ${codeHash} AND used_at IS NULL
       RETURNING *`
    return rows[0] ? toCode(rows[0]) : null
  }

  async codeExists(codeHash: string): Promise<boolean> {
    const s = this.db()
    const rows = await s`SELECT 1 FROM ${this.ns()}.oauth_codes WHERE code_hash = ${codeHash}`
    return rows.length > 0
  }

  // ── tokens ──────────────────────────────────────────────────────────

  async insertToken(row: NewToken): Promise<TokenRecord> {
    const s = this.db()
    const rows = await s`
      INSERT INTO ${this.ns()}.oauth_tokens
        (kind, token_hash, user_id, client_id, scopes, resource, family_id, parent_id,
         auth_time, sid, expires_at)
      VALUES (
        ${row.kind}, ${row.tokenHash}, ${row.userId}, ${row.clientId},
        ${s.json(row.scopes)}, ${row.resource}, ${row.familyId}, ${row.parentId},
        ${row.authTime}, ${row.sid}, ${row.expiresAt}
      )
      RETURNING *`
    return toToken(rows[0])
  }

  async getTokenByHash(tokenHash: string): Promise<TokenRecord | null> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.oauth_tokens WHERE token_hash = ${tokenHash}`
    return rows[0] ? toToken(rows[0]) : null
  }

  async revokeToken(id: string): Promise<boolean> {
    const s = this.db()
    const rows = await s`UPDATE ${this.ns()}.oauth_tokens SET revoked_at = now() WHERE id = ${id} AND revoked_at IS NULL RETURNING id`
    return rows.length > 0
  }

  async revokeFamily(familyId: string): Promise<number> {
    const s = this.db()
    const rows = await s`
      UPDATE ${this.ns()}.oauth_tokens SET revoked_at = now()
       WHERE family_id = ${familyId} AND revoked_at IS NULL
       RETURNING id`
    return rows.length
  }

  async touchToken(id: string): Promise<void> {
    const s = this.db()
    await s`UPDATE ${this.ns()}.oauth_tokens SET last_used_at = now() WHERE id = ${id}`
  }

  // ── signing keys ────────────────────────────────────────────────────

  async listSigningKeys(): Promise<SigningKeyRecord[]> {
    const s = this.db()
    const rows = await s`SELECT * FROM ${this.ns()}.signing_keys ORDER BY created_at DESC`
    return rows.map(toSigningKey)
  }

  async insertSigningKey(row: Omit<SigningKeyRecord, 'createdAt' | 'retiredAt'>): Promise<SigningKeyRecord> {
    const s = this.db()
    const rows = await s`
      INSERT INTO ${this.ns()}.signing_keys (kid, alg, public_jwk, private_enc, is_current)
      VALUES (${row.kid}, ${row.alg}, ${s.json(row.publicJwk)}, ${row.privateEnc}, ${row.isCurrent})
      ON CONFLICT (kid) DO NOTHING
      RETURNING *`
    if (rows[0]) return toSigningKey(rows[0])
    const existing = await s`SELECT * FROM ${this.ns()}.signing_keys WHERE kid = ${row.kid}`
    return toSigningKey(existing[0])
  }

  async markSigningKeyCurrent(kid: string): Promise<void> {
    const s = this.db()
    await s`
      UPDATE ${this.ns()}.signing_keys
         SET is_current = (kid = ${kid})
       WHERE is_current OR kid = ${kid}`
  }

  async retireSigningKey(kid: string): Promise<void> {
    const s = this.db()
    await s`
      UPDATE ${this.ns()}.signing_keys
         SET retired_at = COALESCE(retired_at, now()), is_current = false
       WHERE kid = ${kid}`
  }

  // ── audit ───────────────────────────────────────────────────────────

  async logEvent(event: AuthEvent): Promise<void> {
    const s = this.db()
    try {
      await s`
        INSERT INTO ${this.ns()}.auth_events (kind, user_id, client_id, ip, detail)
        VALUES (
          ${event.kind}, ${event.userId ?? null}, ${event.clientId ?? null},
          ${event.ip ?? null}, ${s.json(event.detail ?? {})}
        )`
    }
    catch (err) {
      // An audit write must never take down the request it was describing.
      console.error('[handroll] failed to write auth_event', event.kind, err)
    }
  }

  async countRecentEvents(kind: string, ip: string | null, since: Date): Promise<number> {
    const s = this.db()
    const rows = await s`
      SELECT count(*) AS n FROM ${this.ns()}.auth_events
       WHERE kind = ${kind} AND ip = ${ip} AND at > ${since}`
    return Number(rows[0]?.n ?? 0)
  }
}

export function createPostgresStore(opts: PostgresStoreOptions = {}): PostgresStore {
  return new PostgresStore(opts)
}
