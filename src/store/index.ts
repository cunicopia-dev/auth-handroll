/**
 * The store seam. Every row the auth system reads or writes goes through this
 * interface. `handroll/postgres` ships one implementation; anything else that
 * satisfies the interface works, and nothing in the core imports a driver.
 */

export interface AuthUser {
  id: string
  username: string
  passwordHash: string
  disabled: boolean
  createdAt: Date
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
  expiresAt: Date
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

  // audit
  logEvent(event: AuthEvent): Promise<void>
  /** Events of one kind from one IP since a cutoff. The cheap rate limiter. */
  countRecentEvents(kind: string, ip: string | null, since: Date): Promise<number>

  /** Optional: close pooled connections. Long-lived servers never call it. */
  close?(): Promise<void>
}
