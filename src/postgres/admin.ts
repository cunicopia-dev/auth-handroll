/**
 * User administration. There is no signup route by design, so these five
 * operations are the only way an account comes into existence or leaves.
 *
 * The TOTP secret is encrypted with a key derived from the session secret, so
 * these calls and the running server must agree on it. Change that value and
 * every enrolment stops verifying — resetTotp is the fix.
 */
import { encryptSecret } from '../identity/crypto.js'
import { hashPassword } from '../identity/password.js'
import { DEFAULT_TOTP_ISSUER, newTotpSecret } from '../identity/totp.js'
import type { PostgresStore } from './index.js'

export interface AdminContext {
  store: PostgresStore
  /** Same value the server runs with. Keys the TOTP secret at rest. */
  sessionSecret: string
  /** Shown in the authenticator app. Default 'C4'. */
  totpIssuer?: string
}

export interface Enrolment {
  base32: string
  uri: string
}

export interface UserRow {
  id: string
  username: string
  disabled: boolean
}

export async function findUser(store: PostgresStore, username: string): Promise<UserRow | null> {
  const sql = store.sql()
  const rows = await sql`SELECT id, username, disabled FROM ${store.schemaRef()}.users WHERE username = ${username}`
  return (rows[0] as UserRow | undefined) ?? null
}

export async function createUser(ctx: AdminContext, username: string, password: string): Promise<{ id: string } & Enrolment> {
  const sql = ctx.store.sql()
  const passwordHash = await hashPassword(password)
  const { base32, uri } = newTotpSecret(username, ctx.totpIssuer ?? DEFAULT_TOTP_ISSUER)

  const [user] = await sql`
    INSERT INTO ${ctx.store.schemaRef()}.users (username, password_hash) VALUES (${username}, ${passwordHash})
    RETURNING id`
  await sql`
    INSERT INTO ${ctx.store.schemaRef()}.totp (user_id, secret_enc)
    VALUES (${user.id}, ${encryptSecret(base32, ctx.sessionSecret)})`

  return { id: user.id, base32, uri }
}

export async function setPassword(ctx: AdminContext, user: UserRow, password: string): Promise<{ revokedSessions: number }> {
  const sql = ctx.store.sql()
  const passwordHash = await hashPassword(password)
  await sql`UPDATE ${ctx.store.schemaRef()}.users SET password_hash = ${passwordHash} WHERE id = ${user.id}`
  // Every live session used the old password to exist; end them.
  const killed = await sql`
    UPDATE ${ctx.store.schemaRef()}.sessions SET revoked_at = now()
     WHERE user_id = ${user.id} AND revoked_at IS NULL RETURNING id`
  return { revokedSessions: killed.length }
}

export async function resetTotp(ctx: AdminContext, user: UserRow): Promise<Enrolment> {
  const sql = ctx.store.sql()
  const { base32, uri } = newTotpSecret(user.username, ctx.totpIssuer ?? DEFAULT_TOTP_ISSUER)
  await sql`
    INSERT INTO ${ctx.store.schemaRef()}.totp (user_id, secret_enc, enrolled_at, last_used_step)
    VALUES (${user.id}, ${encryptSecret(base32, ctx.sessionSecret)}, now(), NULL)
    ON CONFLICT (user_id) DO UPDATE SET
      secret_enc = EXCLUDED.secret_enc, enrolled_at = now(), last_used_step = NULL`
  return { base32, uri }
}

export async function disableUser(store: PostgresStore, user: UserRow): Promise<{ sessions: number, tokens: number }> {
  const sql = store.sql()
  await sql`UPDATE ${store.schemaRef()}.users SET disabled = true WHERE id = ${user.id}`
  const sessions = await sql`
    UPDATE ${store.schemaRef()}.sessions SET revoked_at = now()
     WHERE user_id = ${user.id} AND revoked_at IS NULL RETURNING id`
  const tokens = await sql`
    UPDATE ${store.schemaRef()}.oauth_tokens SET revoked_at = now()
     WHERE user_id = ${user.id} AND revoked_at IS NULL RETURNING id`
  return { sessions: sessions.length, tokens: tokens.length }
}

export async function deleteUser(store: PostgresStore, user: UserRow): Promise<void> {
  const sql = store.sql()
  // Everything else cascades off the users table. login_attempts does not — it
  // is keyed by the typed username, so it survives the user on purpose. For a
  // deletion that log has no owner left, and leaving it behind would let a
  // throwaway account's failures count toward the IP lockout of a real one.
  await sql`DELETE FROM ${store.schemaRef()}.login_attempts WHERE username = ${user.username}`
  await sql`DELETE FROM ${store.schemaRef()}.users WHERE id = ${user.id}`
}

/**
 * The `email` and `name` columns exist so an id_token can carry those claims
 * without Google in the picture. Neither is a credential and neither is ever
 * treated as verified — `email_verified` is only true for an address a
 * provider vouched for. Pass an empty string to clear one.
 */
export async function setEmail(store: PostgresStore, user: UserRow, email: string): Promise<void> {
  const sql = store.sql()
  const value = email.trim().toLowerCase() || null
  await sql`UPDATE ${store.schemaRef()}.users SET email = ${value} WHERE id = ${user.id}`
}

export async function setName(store: PostgresStore, user: UserRow, name: string): Promise<void> {
  const sql = store.sql()
  const value = name.trim().slice(0, 200) || null
  await sql`UPDATE ${store.schemaRef()}.users SET name = ${value} WHERE id = ${user.id}`
}
