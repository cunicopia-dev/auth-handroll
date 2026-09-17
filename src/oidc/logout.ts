/**
 * RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0).
 *
 * The session dies either way. The only question this file answers is whether
 * the browser may be sent on to a URL the *request* named, and the answer is
 * the same shape as it is for a redirect_uri: exact string match against
 * something the client registered, and the registered value had to sit on the
 * origin allowlist when it was registered. An end_session endpoint that
 * redirects anywhere is an open redirector with a friendly name.
 *
 * Which client is being asked about comes from `id_token_hint` — a token we
 * signed, whose `aud` names the client. A bare `post_logout_redirect_uri` with
 * no hint identifies nobody and gets the signed-out page instead.
 *
 * The URI validation is pure. Imported by tests directly.
 */
import { redirectUriAllowed } from '../oauth/redirects.js'

/**
 * A registered post-logout target, checked the way a redirect_uri is: exact
 * match, plus the allowlist as a second opinion in case the row predates a
 * tightened list.
 */
export function postLogoutUriAllowed(uri: string, registered: string[], origins: string[]): boolean {
  if (!uri) return false
  if (!registered.includes(uri)) return false
  return redirectUriAllowed(uri, origins)
}

/**
 * Validate the array a client offers at registration. Same rules as
 * redirect_uris, and the same refusal, so a client cannot smuggle a target
 * past the allowlist by calling it a logout URL.
 */
export type PostLogoutParse =
  | { ok: true, uris: string[] }
  | { ok: false, error: string }

export function parsePostLogoutRedirectUris(value: unknown, origins: string[]): PostLogoutParse {
  if (value === undefined || value === null) return { ok: true, uris: [] }
  if (!Array.isArray(value)) return { ok: false, error: 'post_logout_redirect_uris must be an array' }
  if (value.length > 10) return { ok: false, error: 'too many post_logout_redirect_uris' }

  const uris: string[] = []
  for (const uri of value) {
    if (typeof uri !== 'string' || !redirectUriAllowed(uri, origins)) {
      return {
        ok: false,
        error: `post_logout_redirect_uri is not on an allowed origin: ${typeof uri === 'string' ? uri : '(non-string)'}`,
      }
    }
    if (!uris.includes(uri)) uris.push(uri)
  }
  return { ok: true, uris }
}

/** Build the redirect back to the RP, echoing `state` when it gave one. */
export function postLogoutRedirect(uri: string, state: string): string {
  const url = new URL(uri)
  if (state) url.searchParams.set('state', state)
  return url.toString()
}
