/**
 * `prompt` and `max_age`: the two parameters that let a relying party say what
 * it wants the authorization endpoint to *do* rather than what it wants back.
 *
 * Three values, and they are mutually exclusive in one direction only:
 *
 *   none     never show the human anything. If that cannot be honoured, the
 *            answer is an error redirect, not a page. This is how an RP does a
 *            silent "am I still signed in?" check in a hidden iframe.
 *   login    ignore the session that exists and authenticate again.
 *   consent  ask again even though consent is remembered.
 *
 * `max_age` is the same idea expressed in seconds: a session older than that
 * counts as no session at all, which is `prompt=login` arrived at by arithmetic.
 *
 * Pure — no store, no h3. Imported by tests directly.
 */

export const PROMPT_VALUES = ['none', 'login', 'consent'] as const
export type PromptValue = typeof PROMPT_VALUES[number]

export type PromptParse =
  | { ok: true, values: PromptValue[] }
  | { ok: false, error: string }

/**
 * Space-delimited, per OIDC Core §3.1.2.1. `none` cannot travel with anything
 * else: "show nothing" and "show the login page" is not a request anyone can
 * honour, and guessing which half the RP meant is worse than refusing.
 */
export function parsePrompt(raw: string | null | undefined): PromptParse {
  const parts = String(raw ?? '').trim().split(/\s+/).filter(Boolean)
  if (!parts.length) return { ok: true, values: [] }

  const seen: PromptValue[] = []
  for (const p of parts) {
    if (!(PROMPT_VALUES as readonly string[]).includes(p)) {
      return { ok: false, error: `unsupported prompt value: ${p}` }
    }
    if (!seen.includes(p as PromptValue)) seen.push(p as PromptValue)
  }
  if (seen.includes('none') && seen.length > 1) {
    return { ok: false, error: 'prompt=none cannot be combined with other prompt values' }
  }
  return { ok: true, values: seen }
}

/** `max_age` must be a non-negative integer number of seconds, or absent. */
export function parseMaxAge(raw: string | null | undefined): { ok: true, maxAge: number | null } | { ok: false, error: string } {
  const value = String(raw ?? '').trim()
  if (!value) return { ok: true, maxAge: null }
  if (!/^\d+$/.test(value)) return { ok: false, error: 'max_age must be a non-negative integer number of seconds' }
  return { ok: true, maxAge: Number(value) }
}

/** True when the session is older than the RP is willing to accept. */
export function maxAgeExceeded(authTime: Date | null | undefined, maxAge: number | null, now = Date.now()): boolean {
  if (maxAge === null || maxAge === undefined) return false
  if (!authTime) return true
  return now - authTime.getTime() > maxAge * 1000
}

export interface PromptSituation {
  prompt: PromptValue[]
  maxAge: number | null
  hasSession: boolean
  /** When the current session was established. Null when there is none. */
  authTime: Date | null
  /** Does stored consent already cover the scopes being asked for? */
  hasConsent: boolean
  now?: number
}

export type PromptAction =
  /** Render the login page (and resume the authorize afterwards). */
  | { action: 'login' }
  /** Render the consent screen. */
  | { action: 'consent' }
  /** Everything is already true: mint the code. */
  | { action: 'issue' }
  /** prompt=none could not be honoured: redirect with this error. */
  | { action: 'error', error: 'login_required' | 'consent_required', description: string }

/**
 * The whole decision, in one place, so the handler is a switch and not a
 * thicket of ifs. Order matters: authentication before authorization, always,
 * because "who are you" has to be answered before "may they".
 */
export function evaluatePrompt(s: PromptSituation): PromptAction {
  const now = s.now ?? Date.now()
  const stale = maxAgeExceeded(s.authTime, s.maxAge, now)
  const authenticated = s.hasSession && !stale

  if (s.prompt.includes('none')) {
    if (!authenticated) {
      return {
        action: 'error',
        error: 'login_required',
        description: stale && s.hasSession
          ? 'the session is older than max_age and prompt=none forbids re-authentication'
          : 'no active session and prompt=none forbids showing a login page',
      }
    }
    if (!s.hasConsent) {
      return {
        action: 'error',
        error: 'consent_required',
        description: 'consent has not been given for these scopes and prompt=none forbids asking',
      }
    }
    return { action: 'issue' }
  }

  if (!authenticated || s.prompt.includes('login')) return { action: 'login' }
  if (!s.hasConsent || s.prompt.includes('consent')) return { action: 'consent' }
  return { action: 'issue' }
}

/**
 * The authorize URL to come back to after a forced login.
 *
 * `prompt=login` has to be dropped on the way, or the login that satisfied it
 * lands back on an authorize request still demanding a login, forever. Every
 * other parameter survives verbatim, `max_age` included — a fresh session
 * passes it by construction.
 */
export function returnToWithoutForcedLogin(search: string): string {
  const params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search)
  const prompt = parsePrompt(params.get('prompt'))
  if (prompt.ok && prompt.values.includes('login')) {
    const rest = prompt.values.filter(v => v !== 'login')
    if (rest.length) params.set('prompt', rest.join(' '))
    else params.delete('prompt')
  }
  const q = params.toString()
  return q ? `?${q}` : ''
}
