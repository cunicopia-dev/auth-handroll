/**
 * Tests for the pure parts of "Continue with Google".
 *
 * Run with: npm test (which builds first, then tests the built package).
 *
 * WHY these: each is a check whose failure is invisible — the flow still ends
 * with a session, just the wrong one, or anyone's.
 *
 *   - The allowlist is the whole authorization decision. A case-sensitive
 *     compare silently refuses kc; a sloppy one silently admits somebody else.
 *   - The id_token is attacker-reachable JSON until its signature is checked.
 *     A verifier that skips the signature, accepts `alg: none`, ignores `aud`,
 *     or forgets the nonce still logs a user in, on a token anyone can mint.
 *   - The flow cookie holds state, the PKCE verifier and the nonce. If a
 *     tampered cookie opens, all three of those checks are the attacker's to
 *     choose.
 *
 * The RSA key pair is generated here, so nothing in this file reaches Google.
 */
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { createSign, generateKeyPairSync } from 'node:crypto'

import {
  CLOCK_SKEW_MS, FLOW_TTL_MS,
  authorizeUrl, buildGoogleConfig, emailAllowed, googleEndpoints, googleProviders, linkTarget,
  newFlowState, openFlow, parseAllowedEmails, pkceChallenge, sealFlow, verifyIdToken,
  verifyPkceS256,
} from '../dist/index.js'

const SECRET = 'test-master-secret-'.repeat(3)
const CLIENT_ID = '1234567890-abc.apps.googleusercontent.com'
const ISSUERS = ['https://accounts.google.com', 'accounts.google.com']

// ── a local RS256 key pair, exported as a JWKS ────────────────────────
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const pubJwk = publicKey.export({ format: 'jwk' }) as Record<string, string>
const JWKS = { keys: [{ kty: 'RSA', use: 'sig', alg: 'RS256', kid: 'test-key', n: pubJwk.n, e: pubJwk.e }] }

const { privateKey: otherPrivate } = generateKeyPairSync('rsa', { modulusLength: 2048 })

const b64u = (value: unknown) => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')

function signJwt(payload: Record<string, any>, opts: { alg?: string, kid?: string | null, key?: any } = {}): string {
  const header: Record<string, any> = { alg: opts.alg ?? 'RS256', typ: 'JWT' }
  if (opts.kid !== null) header.kid = opts.kid ?? 'test-key'
  const body = `${b64u(header)}.${b64u(payload)}`
  const signer = createSign('RSA-SHA256')
  signer.update(body)
  signer.end()
  return `${body}.${signer.sign(opts.key ?? privateKey).toString('base64url')}`
}

const NONCE = 'nonce-under-test'
const now = Date.now()
const goodClaims = () => ({
  iss: 'https://accounts.google.com',
  aud: CLIENT_ID,
  sub: '109876543210987654321',
  email: 'KC@Profitelligence.com',
  email_verified: true,
  nonce: NONCE,
  iat: Math.floor(now / 1000) - 10,
  exp: Math.floor(now / 1000) + 3600,
  name: 'Keith',
})

const verify = (token: string, over: Record<string, any> = {}) =>
  verifyIdToken(token, { jwks: JWKS, clientId: CLIENT_ID, issuers: ISSUERS, nonce: NONCE, now, ...over })

// ── allowlist ─────────────────────────────────────────────────────────

describe('allowlist', () => {
  const allowed = parseAllowedEmails('  KC@Profitelligence.com , kc@example.org ,, ')

  test('parses a comma list into lowercase trimmed addresses', () => {
    assert.deepEqual(allowed, ['kc@profitelligence.com', 'kc@example.org'])
  })

  test('de-duplicates', () => {
    assert.deepEqual(parseAllowedEmails('a@b.com, A@B.com'), ['a@b.com'])
  })

  test('empty list means nobody', () => {
    assert.deepEqual(parseAllowedEmails(''), [])
    assert.deepEqual(parseAllowedEmails(undefined), [])
    assert.equal(emailAllowed('kc@profitelligence.com', []), false)
  })

  test('matches regardless of case and surrounding space', () => {
    assert.equal(emailAllowed('kc@profitelligence.com', allowed), true)
    assert.equal(emailAllowed('  KC@PROFITELLIGENCE.COM  ', allowed), true)
  })

  test('refuses a near miss', () => {
    assert.equal(emailAllowed('kc@profitelligence.co', allowed), false)
    assert.equal(emailAllowed('kc@profitelligence.com.evil.test', allowed), false)
    assert.equal(emailAllowed('evil+kc@profitelligence.com', allowed), false)
    assert.equal(emailAllowed('', allowed), false)
    assert.equal(emailAllowed(null, allowed), false)
    assert.equal(emailAllowed(undefined, allowed), false)
  })

  test('no domain wildcard', () => {
    assert.equal(emailAllowed('someone@profitelligence.com', allowed), false)
  })
})

describe('configured', () => {
  const full = {
    clientId: CLIENT_ID,
    clientSecret: 'secret',
    allowedEmails: 'kc@profitelligence.com',
  }

  test('needs id, secret and at least one allowed email', () => {
    assert.equal(buildGoogleConfig(full).configured, true)
    assert.equal(buildGoogleConfig({ ...full, clientId: '' }).configured, false)
    assert.equal(buildGoogleConfig({ ...full, clientSecret: '' }).configured, false)
    assert.equal(buildGoogleConfig({ ...full, allowedEmails: '' }).configured, false)
    assert.equal(buildGoogleConfig({}).configured, false)
  })

  test('an unconfigured provider offers no button', () => {
    assert.deepEqual(googleProviders(buildGoogleConfig({}), null), [])
    const on = googleProviders(buildGoogleConfig(full), null)
    assert.equal(on.length, 1)
    assert.equal(on[0].href, '/oauth/login/google')
  })

  test('the button carries return_to, encoded', () => {
    const [provider] = googleProviders(buildGoogleConfig(full), '/oauth/authorize?client_id=x&state=y')
    assert.equal(provider.href, '/oauth/login/google?return_to=%2Foauth%2Fauthorize%3Fclient_id%3Dx%26state%3Dy')
  })
})

// ── endpoints and the authorize URL ───────────────────────────────────

describe('endpoints', () => {
  const cfg = buildGoogleConfig({
    clientId: CLIENT_ID,
    clientSecret: 'secret',
    allowedEmails: 'kc@profitelligence.com',
  })

  test('defaults to the real Google', () => {
    const e = googleEndpoints(cfg)
    assert.equal(e.authorize, 'https://accounts.google.com/o/oauth2/v2/auth')
    assert.equal(e.token, 'https://oauth2.googleapis.com/token')
    assert.equal(e.discovery, 'https://accounts.google.com/.well-known/openid-configuration')
    assert.deepEqual(e.issuers, ISSUERS)
  })

  test('an issuer base override moves all of them together', () => {
    const e = googleEndpoints({ ...cfg, issuerBase: 'http://127.0.0.1:3012' })
    assert.equal(e.authorize, 'http://127.0.0.1:3012/o/oauth2/v2/auth')
    assert.equal(e.token, 'http://127.0.0.1:3012/token')
    assert.equal(e.discovery, 'http://127.0.0.1:3012/.well-known/openid-configuration')
    assert.deepEqual(e.issuers, ['http://127.0.0.1:3012'])
  })

  test('the authorize URL carries S256, nonce, state and an exact redirect_uri', () => {
    const flow = newFlowState('/oauth/authorize?x=1')
    const url = new URL(authorizeUrl(cfg, 'https://jr.example.net', flow))
    assert.equal(url.searchParams.get('client_id'), CLIENT_ID)
    assert.equal(url.searchParams.get('redirect_uri'), 'https://jr.example.net/oauth/login/google/callback')
    assert.equal(url.searchParams.get('response_type'), 'code')
    assert.equal(url.searchParams.get('scope'), 'openid email profile')
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    assert.equal(url.searchParams.get('state'), flow.state)
    assert.equal(url.searchParams.get('nonce'), flow.nonce)
    assert.equal(url.searchParams.get('access_type'), 'online')
    assert.equal(url.searchParams.get('prompt'), 'select_account')
    // The challenge is the one Google will hash our verifier back to.
    assert.equal(url.searchParams.get('code_challenge'), pkceChallenge(flow.verifier))
    assert.equal(verifyPkceS256(url.searchParams.get('code_challenge')!, flow.verifier), true)
  })

  test('a trailing slash on the issuer does not double up the redirect_uri', () => {
    const url = new URL(authorizeUrl(cfg, 'https://jr.example.net/', newFlowState(null)))
    assert.equal(url.searchParams.get('redirect_uri'), 'https://jr.example.net/oauth/login/google/callback')
  })
})

// ── the flow cookie ───────────────────────────────────────────────────

describe('flow cookie', () => {
  test('round trips', () => {
    const flow = newFlowState('/oauth/authorize?client_id=x')
    const opened = openFlow(sealFlow(flow, SECRET), SECRET)
    assert.deepEqual(opened, flow)
  })

  test('a null return_to survives as null', () => {
    const flow = newFlowState(null)
    assert.equal(openFlow(sealFlow(flow, SECRET), SECRET)!.returnTo, null)
  })

  test('the sealed blob leaks neither the verifier nor the nonce', () => {
    const flow = newFlowState(null)
    const sealed = sealFlow(flow, SECRET)
    assert.equal(sealed.includes(flow.verifier), false)
    assert.equal(sealed.includes(flow.nonce), false)
    assert.equal(sealed.includes(flow.state), false)
  })

  test('rejects a flipped byte in the ciphertext', () => {
    const sealed = sealFlow(newFlowState(null), SECRET)
    const parts = sealed.split('.')
    const ct = Buffer.from(parts[3], 'base64url')
    ct[0] ^= 0x01
    parts[3] = ct.toString('base64url')
    assert.equal(openFlow(parts.join('.'), SECRET), null)
  })

  test('rejects a flipped byte in the auth tag or the IV', () => {
    for (const index of [1, 2]) {
      const parts = sealFlow(newFlowState(null), SECRET).split('.')
      const buf = Buffer.from(parts[index], 'base64url')
      buf[0] ^= 0x01
      parts[index] = buf.toString('base64url')
      assert.equal(openFlow(parts.join('.'), SECRET), null)
    }
  })

  test('rejects a blob sealed with another secret', () => {
    const sealed = sealFlow(newFlowState(null), 'a-completely-different-master-secret')
    assert.equal(openFlow(sealed, SECRET), null)
  })

  test('rejects garbage, empty and missing cookies', () => {
    assert.equal(openFlow('', SECRET), null)
    assert.equal(openFlow(undefined, SECRET), null)
    assert.equal(openFlow('not-a-sealed-value', SECRET), null)
    assert.equal(openFlow('v1.a.b.c', SECRET), null)
  })

  test('expires after ten minutes', () => {
    const flow = newFlowState(null)
    const sealed = sealFlow(flow, SECRET)
    assert.notEqual(openFlow(sealed, SECRET, flow.at + FLOW_TTL_MS - 1000), null)
    assert.equal(openFlow(sealed, SECRET, flow.at + FLOW_TTL_MS + 1000), null)
  })

  test('refuses a cookie minted in the future', () => {
    const flow = { ...newFlowState(null), at: Date.now() + 10 * CLOCK_SKEW_MS }
    assert.equal(openFlow(sealFlow(flow, SECRET), SECRET), null)
  })
})

// ── id_token verification ─────────────────────────────────────────────

describe('id_token verification', () => {
  test('accepts a well-formed token and lowercases the email', () => {
    const result = verify(signJwt(goodClaims()))
    assert.equal(result.ok, true)
    assert.equal(result.ok && result.claims.email, 'kc@profitelligence.com')
    assert.equal(result.ok && result.claims.sub, '109876543210987654321')
    assert.equal(result.ok && result.claims.emailVerified, true)
  })

  test('accepts the bare "accounts.google.com" spelling of iss', () => {
    assert.equal(verify(signJwt({ ...goodClaims(), iss: 'accounts.google.com' })).ok, true)
  })

  const rejects = (label: string, token: string, reason: string, over?: Record<string, any>) => {
    test(label, () => {
      const result = verify(token, over)
      assert.equal(result.ok, false)
      assert.equal(result.ok === false && result.reason, reason)
    })
  }

  rejects('rejects a signature from another key', signJwt(goodClaims(), { key: otherPrivate }), 'bad_signature')
  rejects('rejects a payload edited after signing', (() => {
    const parts = signJwt(goodClaims()).split('.')
    parts[1] = b64u({ ...goodClaims(), email: 'evil@example.test' })
    return parts.join('.')
  })(), 'bad_signature')
  rejects('rejects alg: none', (() => {
    const header = b64u({ alg: 'none', typ: 'JWT', kid: 'test-key' })
    return `${header}.${b64u(goodClaims())}.`
  })(), 'bad_alg')
  rejects('rejects an unknown kid', signJwt(goodClaims(), { kid: 'not-our-key' }), 'unknown_kid')
  rejects('rejects a foreign issuer', signJwt({ ...goodClaims(), iss: 'https://accounts.google.com.evil.test' }), 'bad_iss')
  rejects('rejects another application\'s audience', signJwt({ ...goodClaims(), aud: 'someone-elses-client-id' }), 'bad_aud')
  rejects('rejects an expired token', signJwt({ ...goodClaims(), exp: Math.floor(now / 1000) - 120 }), 'expired')
  rejects('rejects a token with no exp', signJwt((() => { const c: any = goodClaims(); delete c.exp; return c })()), 'no_exp')
  rejects('rejects a token issued in the future', signJwt({ ...goodClaims(), iat: Math.floor(now / 1000) + 600 }), 'issued_in_future')
  rejects('rejects a replayed nonce from another flow', signJwt({ ...goodClaims(), nonce: 'some-other-flows-nonce' }), 'bad_nonce')
  rejects('rejects a missing nonce', signJwt((() => { const c: any = goodClaims(); delete c.nonce; return c })()), 'bad_nonce')
  rejects('rejects an unverified email', signJwt({ ...goodClaims(), email_verified: false }), 'email_unverified')
  rejects('rejects a missing email_verified claim', signJwt((() => { const c: any = goodClaims(); delete c.email_verified; return c })()), 'email_unverified')
  rejects('rejects a missing email', signJwt((() => { const c: any = goodClaims(); delete c.email; return c })()), 'no_email')
  rejects('rejects a missing sub', signJwt((() => { const c: any = goodClaims(); delete c.sub; return c })()), 'no_sub')
  rejects('rejects a malformed token', 'not.a.jwt', 'undecodable')
  rejects('rejects a two-part token', 'aaa.bbb', 'malformed')
  rejects('rejects an empty token', '', 'malformed')

  test('a token valid inside the skew still passes', () => {
    const token = signJwt({ ...goodClaims(), exp: Math.floor(now / 1000) - 10 })
    assert.equal(verify(token).ok, true)
  })

  test('an empty JWKS verifies nothing', () => {
    assert.equal(verify(signJwt(goodClaims()), { jwks: { keys: [] } }).ok, false)
  })

  test('a multi-audience token needs azp to be us', () => {
    const shared = { ...goodClaims(), aud: [CLIENT_ID, 'another-client'] }
    assert.equal(verify(signJwt({ ...shared, azp: 'another-client' })).ok, false)
    assert.equal(verify(signJwt({ ...shared, azp: CLIENT_ID })).ok, true)
  })

  test('email_verified as the string "true" is accepted', () => {
    assert.equal(verify(signJwt({ ...goodClaims(), email_verified: 'true' })).ok, true)
  })
})

// ── linking ───────────────────────────────────────────────────────────

describe('link target', () => {
  const user = (id: string, disabled = false) => ({ id, disabled })

  test('links to the single non-disabled user', () => {
    assert.equal(linkTarget([user('a')])?.id, 'a')
    assert.equal(linkTarget([user('a'), user('b', true)])?.id, 'a')
  })

  test('refuses to guess between two live users', () => {
    assert.equal(linkTarget([user('a'), user('b')]), null)
  })

  test('refuses when there is nobody', () => {
    assert.equal(linkTarget([]), null)
    assert.equal(linkTarget([user('a', true)]), null)
  })
})
