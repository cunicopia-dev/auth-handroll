/**
 * Tests for the pure parts of the OpenID Connect layer.
 *
 * WHY these five: each is a place where a wrong answer is silent and the flow
 * still "works". An at_hash computed over the whole digest instead of its
 * left half verifies against nothing, and the client reports "login failed".
 * A claim builder that emits `email: null` tells the relying party the user's
 * address is nothing. A prompt evaluator that treats prompt=none as "just show
 * the page" turns a silent session check into a login page in a hidden iframe.
 * A client-auth matcher that accepts a secret from a public client makes the
 * registration meaningless. A post-logout validator that prefix-matches turns
 * end_session into an open redirector with a specification to point at.
 *
 * Nothing here touches Postgres or a live request.
 */
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'

import {
  DEFAULT_REDIRECT_ORIGINS, OIDC_SCOPES,
  atHash, buildIdTokenClaims, buildProfileClaims, checkClientAuth, evaluatePrompt,
  hashClientSecret, kidFor, maxAgeExceeded, mintClientSecret, parseBasicAuth, parseMaxAge,
  parsePostLogoutRedirectUris, parsePrompt, parseScope, postLogoutUriAllowed, publicJwkOf,
  publishable, readClientAuth, returnToWithoutForcedLogin, unixTime,
} from '../dist/index.js'

const ORIGINS = [...DEFAULT_REDIRECT_ORIGINS]

const USER = {
  username: 'kc',
  email: null as string | null,
  name: null as string | null,
  createdAt: new Date('2025-01-02T03:04:05.000Z'),
}

const identity = (over = {}) => ({
  provider: 'google',
  subject: 'sub-1',
  userId: 'u1',
  email: 'kc@example.com',
  emailVerified: true,
  linkedAt: new Date(),
  lastLoginAt: null,
  ...over,
})

describe('at_hash', () => {
  test('is the left-most 128 bits of the SHA-256, base64url', () => {
    const token = 'c4at_' + randomBytes(32).toString('base64url')
    const full = createHash('sha256').update(token, 'ascii').digest()
    assert.equal(atHash(token), full.subarray(0, 16).toString('base64url'))
  })

  test('is 22 base64url characters — 16 bytes, no padding', () => {
    assert.match(atHash('c4at_anything'), /^[A-Za-z0-9_-]{22}$/)
  })

  test('is not the whole digest', () => {
    const token = 'c4at_abc'
    const whole = createHash('sha256').update(token, 'ascii').digest('base64url')
    assert.notEqual(atHash(token), whole)
  })

  test('changes with the token', () => {
    assert.notEqual(atHash('c4at_one'), atHash('c4at_two'))
  })
})

describe('id_token claims', () => {
  const base = {
    issuer: 'https://c4.example',
    subject: 'user-uuid',
    audience: 'dcr_abc',
    scopes: ['openid'],
    now: Date.parse('2026-01-01T00:00:00.000Z'),
  }

  test('carries the six claims every relying party checks', () => {
    const c = buildIdTokenClaims(base)
    assert.equal(c.iss, 'https://c4.example')
    assert.equal(c.sub, 'user-uuid')
    assert.equal(c.aud, 'dcr_abc')
    assert.equal(c.iat, base.now / 1000)
    assert.equal(c.exp, base.now / 1000 + 3600)
  })

  test('omits, never nulls, the optional claims', () => {
    const c = buildIdTokenClaims(base)
    for (const k of ['nonce', 'at_hash', 'sid', 'auth_time', 'email', 'name']) {
      assert.equal(k in c, false, `${k} should be absent`)
    }
  })

  test('replays the nonce and binds the access token', () => {
    const c = buildIdTokenClaims({ ...base, nonce: 'n-123', accessToken: 'c4at_x' })
    assert.equal(c.nonce, 'n-123')
    assert.equal(c.at_hash, atHash('c4at_x'))
  })

  test('auth_time and sid come from the session, in seconds', () => {
    const authTime = new Date('2025-12-31T23:00:00.000Z')
    const c = buildIdTokenClaims({ ...base, authTime, sid: 'session-uuid' })
    assert.equal(c.auth_time, unixTime(authTime))
    assert.equal(c.sid, 'session-uuid')
  })

  test('an empty nonce is no nonce', () => {
    assert.equal('nonce' in buildIdTokenClaims({ ...base, nonce: '' }), false)
  })
})

describe('profile claims', () => {
  test('openid alone says nothing about the human', () => {
    assert.deepEqual(buildProfileClaims(USER, [identity()], ['openid']), {})
  })

  test('a verified provider identity is the verified email', () => {
    const c = buildProfileClaims(USER, [identity()], ['openid', 'email'])
    assert.equal(c.email, 'kc@example.com')
    assert.equal(c.email_verified, true)
  })

  test('the stored column is an email but never a verified one', () => {
    const c = buildProfileClaims({ ...USER, email: 'typed@example.com' }, [], ['email'])
    assert.equal(c.email, 'typed@example.com')
    assert.equal(c.email_verified, false)
  })

  test('a provider identity beats the column, and an unverified one is still unverified', () => {
    const c = buildProfileClaims(
      { ...USER, email: 'typed@example.com' },
      [identity({ email: 'linked@example.com', emailVerified: false })],
      ['email'],
    )
    assert.equal(c.email, 'linked@example.com')
    assert.equal(c.email_verified, false)
  })

  test('no address anywhere means no claim at all', () => {
    const c = buildProfileClaims(USER, [], ['email'])
    assert.equal('email' in c, false)
    assert.equal('email_verified' in c, false)
  })

  test('profile carries the username always and the name only when set', () => {
    const bare = buildProfileClaims(USER, [], ['profile'])
    assert.equal(bare.preferred_username, 'kc')
    assert.equal('name' in bare, false)
    assert.equal(bare.updated_at, unixTime(USER.createdAt))

    const named = buildProfileClaims({ ...USER, name: 'Keith' }, [], ['profile'])
    assert.equal(named.name, 'Keith')
  })

  test('email scope does not leak the profile, and vice versa', () => {
    const e = buildProfileClaims({ ...USER, email: 'a@b.c', name: 'Keith' }, [], ['email'])
    assert.equal('preferred_username' in e, false)
    const p = buildProfileClaims({ ...USER, email: 'a@b.c', name: 'Keith' }, [], ['profile'])
    assert.equal('email' in p, false)
  })
})

describe('scope parsing with the OIDC three', () => {
  const supported = ['c4:read', 'c4:write', 'openid', 'email', 'profile']

  test('openid is only ever granted when it is asked for', () => {
    assert.deepEqual(parseScope('', supported, ['c4:read']).scopes, ['c4:read'])
    assert.deepEqual(parseScope(undefined, supported, ['c4:read']).scopes, ['c4:read'])
    assert.deepEqual(parseScope('openid email', supported, ['c4:read']).scopes, ['openid', 'email'])
  })

  test('the three are exactly openid, email and profile', () => {
    assert.deepEqual(OIDC_SCOPES.map((s: any) => s.name), ['openid', 'email', 'profile'])
  })
})

describe('prompt', () => {
  test('parses the three values and refuses anything else', () => {
    assert.deepEqual(parsePrompt('login consent'), { ok: true, values: ['login', 'consent'] })
    assert.deepEqual(parsePrompt(''), { ok: true, values: [] })
    assert.equal(parsePrompt('select_account').ok, false)
  })

  test('none cannot travel with another value', () => {
    assert.equal(parsePrompt('none login').ok, false)
    assert.equal(parsePrompt('none').ok, true)
  })

  test('max_age is a non-negative integer of seconds, or absent', () => {
    assert.deepEqual(parseMaxAge('60'), { ok: true, maxAge: 60 })
    assert.deepEqual(parseMaxAge('0'), { ok: true, maxAge: 0 })
    assert.deepEqual(parseMaxAge(''), { ok: true, maxAge: null })
    assert.equal(parseMaxAge('-1').ok, false)
    assert.equal(parseMaxAge('soon').ok, false)
  })

  test('max_age measures against the session, and no session is always too old', () => {
    const now = Date.now()
    assert.equal(maxAgeExceeded(new Date(now - 500), 1, now), false)
    assert.equal(maxAgeExceeded(new Date(now - 2000), 1, now), true)
    assert.equal(maxAgeExceeded(null, 1, now), true)
    assert.equal(maxAgeExceeded(null, null, now), false)
  })
})

describe('prompt evaluation', () => {
  const now = Date.now()
  const live = { hasSession: true, authTime: new Date(now - 1000), hasConsent: true, maxAge: null, now }

  test('a live, consented session goes straight to a code', () => {
    assert.deepEqual(evaluatePrompt({ ...live, prompt: [] }), { action: 'issue' })
  })

  test('no session means the login page', () => {
    assert.equal(evaluatePrompt({ ...live, hasSession: false, authTime: null, prompt: [] }).action, 'login')
  })

  test('no consent means the consent screen', () => {
    assert.equal(evaluatePrompt({ ...live, hasConsent: false, prompt: [] }).action, 'consent')
  })

  test('prompt=login ignores a perfectly good session', () => {
    assert.equal(evaluatePrompt({ ...live, prompt: ['login'] }).action, 'login')
  })

  test('prompt=consent ignores remembered consent', () => {
    assert.equal(evaluatePrompt({ ...live, prompt: ['consent'] }).action, 'consent')
  })

  test('prompt=none with no session is login_required, not a page', () => {
    const d = evaluatePrompt({ ...live, hasSession: false, authTime: null, prompt: ['none'] })
    assert.equal(d.action, 'error')
    assert.equal((d as any).error, 'login_required')
  })

  test('prompt=none without consent is consent_required', () => {
    const d = evaluatePrompt({ ...live, hasConsent: false, prompt: ['none'] })
    assert.equal(d.action, 'error')
    assert.equal((d as any).error, 'consent_required')
  })

  test('prompt=none with everything in place still issues', () => {
    assert.deepEqual(evaluatePrompt({ ...live, prompt: ['none'] }), { action: 'issue' })
  })

  test('a session older than max_age is no session — even under prompt=none', () => {
    const stale = { ...live, authTime: new Date(now - 5000), maxAge: 1 }
    assert.equal(evaluatePrompt({ ...stale, prompt: [] }).action, 'login')
    const d = evaluatePrompt({ ...stale, prompt: ['none'] })
    assert.equal((d as any).error, 'login_required')
  })

  test('authentication is settled before authorization', () => {
    // No session and no consent: the answer is login, never consent.
    assert.equal(evaluatePrompt({
      ...live, hasSession: false, authTime: null, hasConsent: false, prompt: ['consent'],
    }).action, 'login')
  })
})

describe('the return_to a forced login comes back to', () => {
  test('drops prompt=login so the login it caused does not demand another', () => {
    assert.equal(
      returnToWithoutForcedLogin('?client_id=x&prompt=login&state=s'),
      '?client_id=x&state=s',
    )
  })

  test('keeps the other prompt values', () => {
    assert.equal(
      returnToWithoutForcedLogin('?prompt=login+consent'),
      '?prompt=consent',
    )
  })

  test('leaves everything else alone, max_age included', () => {
    assert.equal(returnToWithoutForcedLogin('?max_age=1&scope=openid'), '?max_age=1&scope=openid')
    assert.equal(returnToWithoutForcedLogin(''), '')
  })
})

describe('client authentication', () => {
  const secret = mintClientSecret()
  const confidential = { tokenEndpointAuthMethod: 'client_secret_basic', clientSecretHash: hashClientSecret(secret) }
  const post = { tokenEndpointAuthMethod: 'client_secret_post', clientSecretHash: hashClientSecret(secret) }
  const publicClient = { tokenEndpointAuthMethod: 'none', clientSecretHash: null }
  const basicHeader = (id: string, s: string) => 'Basic ' + Buffer.from(`${id}:${s}`).toString('base64')

  test('a minted secret is prefixed and long', () => {
    assert.match(secret, /^c4cs_[A-Za-z0-9_-]{43}$/)
  })

  test('the stored value is a hash, never the secret', () => {
    assert.notEqual(hashClientSecret(secret), secret)
    assert.match(hashClientSecret(secret), /^[0-9a-f]{64}$/)
  })

  test('Basic decodes to a pair, and garbage decodes to nothing', () => {
    assert.deepEqual(parseBasicAuth(basicHeader('dcr_a', 'sec')), { clientId: 'dcr_a', clientSecret: 'sec' })
    assert.equal(parseBasicAuth('Bearer xyz'), null)
    assert.equal(parseBasicAuth(''), null)
    assert.equal(parseBasicAuth(undefined), null)
  })

  test('the header wins over the body, and a disagreement is fatal', () => {
    const a = readClientAuth(basicHeader('dcr_a', secret), { client_id: 'dcr_a' })
    assert.equal(a.via, 'basic')
    assert.equal(a.conflict, false)

    const b = readClientAuth(basicHeader('dcr_a', secret), { client_id: 'dcr_b' })
    assert.equal(b.conflict, true)
    assert.equal(checkClientAuth(confidential, b).ok, false)
  })

  test('a confidential client passes with the right secret by its own method', () => {
    assert.equal(checkClientAuth(confidential, readClientAuth(basicHeader('dcr_a', secret), {})).ok, true)
    assert.equal(checkClientAuth(post, readClientAuth(null, { client_id: 'dcr_a', client_secret: secret })).ok, true)
  })

  test('the wrong secret is 401 invalid_client', () => {
    const r = checkClientAuth(confidential, readClientAuth(basicHeader('dcr_a', 'c4cs_wrong'), {}))
    assert.equal(r.ok, false)
    assert.equal((r as any).status, 401)
    assert.equal((r as any).error, 'invalid_client')
    assert.equal((r as any).challenge, true)
  })

  test('no secret at all from a confidential client is refused', () => {
    const r = checkClientAuth(confidential, readClientAuth(null, { client_id: 'dcr_a' }))
    assert.equal(r.ok, false)
    assert.equal((r as any).challenge, true)
  })

  test('the right secret by the wrong method is refused', () => {
    assert.equal(checkClientAuth(confidential, readClientAuth(null, { client_id: 'dcr_a', client_secret: secret })).ok, false)
    assert.equal(checkClientAuth(post, readClientAuth(basicHeader('dcr_a', secret), {})).ok, false)
  })

  test('a public client passes by presenting nothing', () => {
    assert.equal(checkClientAuth(publicClient, readClientAuth(null, { client_id: 'dcr_a' })).ok, true)
  })

  test('a public client presenting a secret is refused, not quietly allowed', () => {
    const viaPost = checkClientAuth(publicClient, readClientAuth(null, { client_id: 'dcr_a', client_secret: secret }))
    assert.equal(viaPost.ok, false)
    assert.equal((viaPost as any).error, 'invalid_client')

    const viaBasic = checkClientAuth(publicClient, readClientAuth(basicHeader('dcr_a', secret), {}))
    assert.equal(viaBasic.ok, false)
    assert.equal((viaBasic as any).challenge, true)
  })

  test('a confidential registration with no stored hash can never authenticate', () => {
    const broken = { tokenEndpointAuthMethod: 'client_secret_basic', clientSecretHash: null }
    assert.equal(checkClientAuth(broken, readClientAuth(basicHeader('dcr_a', secret), {})).ok, false)
  })
})

describe('post-logout redirect URIs', () => {
  const registered = ['https://claude.ai/done', 'http://127.0.0.1:9/bye']

  test('exact match against what the client registered', () => {
    assert.equal(postLogoutUriAllowed('https://claude.ai/done', registered, ORIGINS), true)
    assert.equal(postLogoutUriAllowed('https://claude.ai/done2', registered, ORIGINS), false)
    assert.equal(postLogoutUriAllowed('https://claude.ai/done/', registered, ORIGINS), false)
    assert.equal(postLogoutUriAllowed('', registered, ORIGINS), false)
  })

  test('a registered URI that is no longer on the allowlist is refused anyway', () => {
    assert.equal(postLogoutUriAllowed('https://evil.example/cb', ['https://evil.example/cb'], ORIGINS), false)
  })

  test('registration takes the same allowlist as redirect_uris', () => {
    assert.deepEqual(parsePostLogoutRedirectUris(['https://claude.ai/x'], ORIGINS), { ok: true, uris: ['https://claude.ai/x'] })
    assert.deepEqual(parsePostLogoutRedirectUris(undefined, ORIGINS), { ok: true, uris: [] })
    assert.equal(parsePostLogoutRedirectUris(['https://evil.example/x'], ORIGINS).ok, false)
    assert.equal(parsePostLogoutRedirectUris('https://claude.ai/x', ORIGINS).ok, false)
    assert.equal(parsePostLogoutRedirectUris([42], ORIGINS).ok, false)
  })

  test('duplicates collapse', () => {
    const r = parsePostLogoutRedirectUris(['https://claude.ai/x', 'https://claude.ai/x'], ORIGINS)
    assert.deepEqual((r as any).uris, ['https://claude.ai/x'])
  })
})

describe('signing keys', () => {
  test('a kid is 16 base64url characters and follows the thumbprint', () => {
    const a = kidFor('thumb-one')
    assert.match(a, /^[A-Za-z0-9_-]{16}$/)
    assert.equal(a, kidFor('thumb-one'))
    assert.notEqual(a, kidFor('thumb-two'))
  })

  test('the published JWK carries no private member', () => {
    const jwk = publicJwkOf({ kty: 'EC', crv: 'P-256', x: 'X', y: 'Y', d: 'PRIVATE' } as any, 'kid1')
    assert.deepEqual(jwk, { kty: 'EC', crv: 'P-256', x: 'X', y: 'Y', kid: 'kid1', alg: 'ES256', use: 'sig' })
    assert.equal('d' in jwk, false)
  })

  test('a retired key stays published for a day and then stops', () => {
    const now = Date.now()
    const rows = [
      { kid: 'live', retiredAt: null },
      { kid: 'just-retired', retiredAt: new Date(now - 60_000) },
      { kid: 'long-gone', retiredAt: new Date(now - 48 * 60 * 60 * 1000) },
    ] as any[]
    assert.deepEqual(publishable(rows, now).map(k => k.kid), ['live', 'just-retired'])
  })
})
