/**
 * Redirect-URI allowlist.
 *
 * A redirect_uri is only acceptable if it sits on one of the configured
 * origins. Loopback is the documented exception: RFC 8252 §7.3 says native
 * apps pick an ephemeral port at runtime, so http://localhost and
 * http://127.0.0.1 match on any port.
 *
 * Pure — no h3, no config import. Imported by tests directly.
 */

export interface OriginRule {
  protocol: string
  hostname: string
  port: string
  loopback: boolean
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase())
}

export function parseOriginRule(origin: string): OriginRule | null {
  let u: URL
  try {
    u = new URL(origin)
  }
  catch {
    return null
  }
  if (u.pathname !== '/' && u.pathname !== '') return null
  return {
    protocol: u.protocol,
    hostname: u.hostname.toLowerCase(),
    port: u.port,
    loopback: isLoopbackHost(u.hostname),
  }
}

export function parseOriginRules(origins: string[]): OriginRule[] {
  return origins.map(parseOriginRule).filter((r): r is OriginRule => r !== null)
}

/**
 * True when `uri` is a usable redirect target on one of `origins`.
 *
 * Requires an absolute http(s) URI with no fragment (RFC 6749 §3.1.2), https
 * everywhere except loopback, and an exact origin match — except loopback,
 * where any port is accepted.
 */
export function redirectUriAllowed(uri: string, origins: string[]): boolean {
  let u: URL
  try {
    u = new URL(uri)
  }
  catch {
    return false
  }
  if (u.hash) return false
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return false
  const loopback = isLoopbackHost(u.hostname)
  if (u.protocol === 'http:' && !loopback) return false

  return parseOriginRules(origins).some((rule) => {
    if (rule.protocol !== u.protocol) return false
    if (rule.hostname !== u.hostname.toLowerCase()) return false
    if (rule.loopback && loopback) return true // any port, any path
    return rule.port === u.port
  })
}

/** Hosts we are willing to fetch a client metadata document from. */
export function allowedClientHosts(origins: string[]): Set<string> {
  return new Set(parseOriginRules(origins).map(r => r.hostname))
}
