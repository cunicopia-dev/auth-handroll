/**
 * Scope parsing. Space-delimited per RFC 6749 §3.3.
 *
 * Pure — imported by tests directly.
 */

export interface ScopeParse {
  ok: boolean
  scopes: string[]
  /** The first scope we do not issue, when ok is false. */
  unknown?: string
}

/**
 * Parse a `scope` parameter against the supported set.
 *
 * Empty / missing means "the default", not "everything": a client that asks
 * for nothing gets the first supported scope, which is the read one by
 * convention. `fallback` overrides that.
 */
export function parseScope(raw: string | null | undefined, supported: string[], fallback: string[] = supported.slice(0, 1)): ScopeParse {
  const requested = String(raw ?? '').trim().split(/\s+/).filter(Boolean)
  if (!requested.length) return { ok: true, scopes: [...fallback] }

  const seen: string[] = []
  for (const s of requested) {
    if (!supported.includes(s)) return { ok: false, scopes: [], unknown: s }
    if (!seen.includes(s)) seen.push(s)
  }
  return { ok: true, scopes: seen }
}

/** Every scope in `required` is present in `granted`. */
export function scopesCover(granted: string[], required: string[]): boolean {
  return required.every(s => granted.includes(s))
}

export function formatScope(scopes: string[]): string {
  return scopes.join(' ')
}
