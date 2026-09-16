/**
 * The single login step: username + password + TOTP code, all in one POST.
 * There is no "password accepted, now show me the 2FA box" state to attack,
 * and a wrong password and a wrong code are indistinguishable from outside.
 *
 * Lockout counts failures in the last 15 minutes for the username OR from the
 * IP. Five of either and the next attempt is refused before any hashing work
 * happens, which also keeps argon2 from being a CPU amplifier.
 */
import type { H3Event } from 'h3'
import { clientIp } from '../http.js'
import type { AuthRuntime } from '../runtime.js'
import type { AuthUser } from '../store/index.js'
import { verifyPassword } from './password.js'
import { verifyTotpCode } from './totp.js'

export type LoginResult =
  | { ok: true, user: AuthUser }
  | { ok: false, status: 401, message: string }
  | { ok: false, status: 429, message: string, retryAfterSeconds: number }

export interface LoginInput {
  username: string
  password: string
  code: string
}

export async function attemptLogin(rt: AuthRuntime, event: H3Event, input: LoginInput): Promise<LoginResult> {
  const cfg = rt.config
  const store = rt.store
  const ip = clientIp(event)
  const username = String(input.username ?? '').trim().toLowerCase()
  const password = String(input.password ?? '')
  const code = String(input.code ?? '')

  const windowStart = new Date(Date.now() - cfg.lockout.windowMs)
  const failures = await store.countRecentFailures(username || null, ip, windowStart)
  if (failures.byUsername >= cfg.lockout.maxFailures || failures.byIp >= cfg.lockout.maxFailures) {
    const retryAfterSeconds = Math.ceil(cfg.lockout.windowMs / 1000)
    // One lockout event per lockout, not one per blocked attempt.
    if (failures.byUsername === cfg.lockout.maxFailures || failures.byIp === cfg.lockout.maxFailures) {
      await store.logEvent({
        kind: 'lockout',
        ip,
        detail: { username, byUsername: failures.byUsername, byIp: failures.byIp },
      })
    }
    return { ok: false, status: 429, message: 'Too many failed attempts. Try again later.', retryAfterSeconds }
  }

  const fail = async (reason: string): Promise<LoginResult> => {
    await store.recordLoginAttempt(username || null, ip, false)
    await store.logEvent({ kind: 'login_failure', ip, detail: { username, reason } })
    return { ok: false, status: 401, message: 'Wrong username, password or code.' }
  }

  if (!username || !password || !code) return fail('missing_field')

  const user = await store.getUserByUsername(username)
  if (!user) return fail('no_such_user')
  if (user.disabled) return fail('disabled')

  if (!(await verifyPassword(user.passwordHash, password))) return fail('bad_password')

  const totp = await store.getTotp(user.id)
  if (!totp) return fail('no_totp_enrolment')

  const step = verifyTotpCode({
    secretEnc: totp.secretEnc,
    masterSecret: cfg.sessionSecret,
    username: user.username,
    issuer: cfg.totpIssuer,
    code,
  })
  if (step === null) return fail('bad_totp')
  if (!(await store.consumeTotpStep(user.id, step))) return fail('totp_replay')

  await store.recordLoginAttempt(username, ip, true)
  await store.logEvent({ kind: 'login_success', userId: user.id, ip, detail: { username } })
  return { ok: true, user }
}
