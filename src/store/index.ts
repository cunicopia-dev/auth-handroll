/**
 * The store seam. Every row the auth system reads or writes goes through this
 * interface. `auth-handroll/postgres` ships one implementation; anything else that
 * satisfies the interface works, and nothing in the core imports a driver.
 */

export interface AuthUser {
  id: string
  username: string
  passwordHash: string
  disabled: boolean
  createdAt: Date
  /** OIDC `email` claim when no federated identity supplies one. Never verified. */
  email: string | null
  /** OIDC `name` claim. */
  name: string | null
}

export interface TotpRecord {
  userId: string
  secretEnc: string
  enrolledAt: Date
  lastUsedStep: number | null
}

export interface SessionRecord {
  id: string
  userId: string
  createdAt: Date
  expiresAt: Date
  lastSeenAt: Date | null
  revokedAt: Date | null
  ip: string | null
  userAgent: string | null
}

export interface FederatedIdentity {
  provider: string
  subject: string
  userId: string
  email: string | null
  emailVerified: boolean
  linkedAt: Date
  lastLoginAt: Date | null
}

export type ClientKind = 'cimd' | 'dcr' | 'static'

export interface ClientRecord {
  clientId: string
  kind: ClientKind
  name: string | null
  redirectUris: string[]
  tokenEndpointAuthMethod: string
  /** sha256 of the issued client secret, or null for a public client. */
  clientSecretHash: string | null
  /** RP-initiated logout targets. Same allowlist rules as redirectUris. */
  postLogoutRedirectUris: string[]
  metadata: Record<string, any>
  fetchedAt: Date | null
  createdAt: Date
  disabled: boolean
}

export interface CodeRecord {
  codeHash: string
  clientId: string
  userId: string
  redirectUri: string
  scopes: string[]
  codeChallenge: string
  codeChallengeMethod: string
  resource: string | null
  /** OIDC `nonce` from the authorization request, replayed into the id_token. */
  nonce: string | null
  /** When the browser session behind this code was established. The `auth_time` claim. */
  authTime: Date | null
  /** Id of that session. The `sid` claim. */
  sid: string | null
  expiresAt: Date
  usedAt: Date | null
  createdAt: Date
}

export interface TokenRecord {
  id: string
  kind: 'access' | 'refresh'
  userId: string
  clientId: string
  scopes: string[]
  resource: string | null
  familyId: string
  parentId: string | null
  /** Carried down from the code so a refresh can re-state `auth_time`. */
  authTime: Date | null
  /** Carried down from the code so a refresh can re-state `sid`. */
  sid: string | null
  expiresAt: Date
  revokedAt: Date | null
  createdAt: Date
  lastUsedAt: Date | null
}

export interface NewToken {
  kind: 'access' | 'refresh'
  tokenHash: string
  userId: string
  clientId: string
  scopes: string[]
  resource: string | null
  familyId: string
  parentId: string | null
  authTime: Date | null
  sid: string | null
  expiresAt: Date
}

/**
 * A key that signs id_tokens. `privateEnc` is the PKCS8 PEM sealed with the
 * session secret; nothing outside the signing module ever opens it.
 */
export interface SigningKeyRecord {
  kid: string
  alg: string
  publicJwk: Record<string, any>
  privateEnc: string
  createdAt: Date
  retiredAt: Date | null
  isCurrent: boolean
}

export interface AuthEvent {
  kind: string
  userId?: string | null
  clientId?: string | null
  ip?: string | null
  detail?: Record<string, any>
}

export interface Store {
  // identity
  getUserByUsername(username: string): Promise<AuthUser | null>
  getUserById(id: string): Promise<AuthUser | null>
  getTotp(userId: string): Promise<TotpRecord | null>
  /** Conditional write: false means the step was already consumed (replay). */
  consumeTotpStep(userId: string, step: number): Promise<boolean>
  recordLoginAttempt(username: string | null, ip: string | null, success: boolean): Promise<void>
  countRecentFailures(username: string | null, ip: string | null, since: Date): Promise<{ byUsername: number, byIp: number }>
  /** Non-disabled accounts, oldest first. `limit` is small on purpose — this answers "is there exactly one?". */
  listActiveUsers(limit: number): Promise<AuthUser[]>

  // federated identity ("Continue with Google")
  getFederatedIdentity(provider: string, subject: string): Promise<FederatedIdentity | null>
  /** Every provider account linked to one user. The id_token's email claim reads this first. */
  listFederatedIdentities(userId: string): Promise<FederatedIdentity[]>
  /** Link on first sight, refresh email + last_login_at after that. */
  upsertFederatedIdentity(row: {
    provider: string
    subject: string
    userId: string
    email: string | null
    emailVerified: boolean
  }): Promise<void>

  // sessions
  createSession(row: { userId: string, tokenHash: string, expiresAt: Date, ip: string | null, userAgent: string | null }): Promise<SessionRecord>
  getSessionByTokenHash(tokenHash: string): Promise<SessionRecord | null>
  touchSession(id: string): Promise<void>
  revokeSessionByTokenHash(tokenHash: string): Promise<string | null>

  // clients
  getClient(clientId: string): Promise<ClientRecord | null>
  upsertClient(row: {
    clientId: string
    kind: ClientKind
    name: string | null
    redirectUris: string[]
    tokenEndpointAuthMethod: string
    /** sha256 of the secret, or null for a public client. */
    clientSecretHash?: string | null
    postLogoutRedirectUris?: string[]
    metadata: Record<string, any>
    fetchedAt: Date | null
  }): Promise<ClientRecord>
  countRecentRegistrations(ip: string | null, since: Date): Promise<number>

  // consent
  getConsent(userId: string, clientId: string): Promise<{ scopes: string[], grantedAt: Date } | null>
  upsertConsent(userId: string, clientId: string, scopes: string[]): Promise<void>

  // codes
  insertCode(row: Omit<CodeRecord, 'usedAt' | 'createdAt'>): Promise<void>
  /** Atomic single use. Returns the row only on the first redemption. */
  consumeCode(codeHash: string): Promise<CodeRecord | null>
  codeExists(codeHash: string): Promise<boolean>

  // tokens
  insertToken(row: NewToken): Promise<TokenRecord>
  getTokenByHash(tokenHash: string): Promise<TokenRecord | null>
  /** Revoke one token. Returns false when it was already revoked, so callers can use it as an atomic gate. */
  revokeToken(id: string): Promise<boolean>
  revokeFamily(familyId: string): Promise<number>
  touchToken(id: string): Promise<void>

  // signing keys (OIDC)
  /** Every key, newest first. Retired ones included — the JWKS publishes them for a day. */
  listSigningKeys(): Promise<SigningKeyRecord[]>
  insertSigningKey(row: Omit<SigningKeyRecord, 'createdAt' | 'retiredAt'>): Promise<SigningKeyRecord>
  /** Exactly one key is current: this one, and no other. */
  markSigningKeyCurrent(kid: string): Promise<void>
  /** Stop signing with it; it stays published until the JWKS window closes. */
  retireSigningKey(kid: string): Promise<void>

  // audit
  logEvent(event: AuthEvent): Promise<void>
  /** Events of one kind from one IP since a cutoff. The cheap rate limiter. */
  countRecentEvents(kind: string, ip: string | null, since: Date): Promise<number>

  /**
   * Optional: the cheapest possible round trip, for a health check. Resolves
   * when the backing store answered, throws when it did not. A store that
   * does not implement it is assumed reachable.
   */
  ping?(): Promise<void>

  /** Optional: close pooled connections. Long-lived servers never call it. */
  close?(): Promise<void>
}
