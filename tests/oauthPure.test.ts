/**
 * Tests for the pure parts of the auth system.
 *
 * Run with: npm test (which builds first, then tests the built package).
 *
 * WHY these five: each one is a place where a wrong answer is silent and the
 * flow still "works". A PKCE check that accepts a mismatched verifier still
 * issues tokens. A redirect allowlist that prefix-matches still redirects —
 * to the attacker. A CIMD validator that skips the client_id equality check
 * still connects ChatGPT. A scope parser that treats unknown scopes as empty
 * still logs you in, with the wrong grant. A token hash that is not stable
 * still passes the happy path, then fails on the next process.
 *
 * Nothing here touches Postgres or a live request; the functions under test
 * are pure.
 */
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'

import {
  ACCESS_PREFIX, CODE_PREFIX, DEFAULT_REDIRECT_ORIGINS, REFRESH_PREFIX,
  allowedClientHosts, cimdUrlAcceptable, familyIdForCode, formatScope, hashToken, isLoopbackHost,
  looksLikeCimd, mintSecret, parseOrigins, parseScope, redirectUriAllowed, safeEqual,
  safeReturnTo, scopesCover, validateClientMetadata, verifyPkceS256,
} from '../dist/index.js'

const ORIGINS = [...DEFAULT_REDIRECT_ORIGINS]
const SUPPORTED = ['c4:read', 'c4:write']

const challengeFor = (verifier: string) => createHash('sha256').update(verifier, 'ascii').digest('base64url')

describe('PKCE S256', () => {
  test('accepts the verifier that produced the challenge', () => {
    const verifier = randomBytes(32).toString('base64url')
    assert.equal(verifyPkceS256(challengeFor(verifier), verifier), true)
  })

  test('rejects a different verifier', () => {
    const verifier = randomBytes(32).toString('base64url')
    const other = randomBytes(32).toString('base64url')
    assert.equal(verifyPkceS256(challengeFor(verifier), other), false)
  })

  test('rejects a plain (non-hashed) verifier used as its own challenge', () => {
    const verifier = randomBytes(32).toString('base64url')
    assert.equal(verifyPkceS256(verifier, verifier), false)
  })

  test('rejects verifiers outside the RFC 7636 length and alphabet', () => {
    assert.equal(verifyPkceS256(challengeFor('short'), 'short'), false)
    const bad = `${'a'.repeat(42)}+` // 43 chars, but '+' is not unreserved
    assert.equal(verifyPkceS256(challengeFor(bad), bad), false)
    const long = 'a'.repeat(129)
    assert.equal(verifyPkceS256(challengeFor(long), long), false)
  })

  test('empty challenge never verifies', () => {
    const verifier = randomBytes(32).toString('base64url')
    assert.equal(verifyPkceS256('', verifier), false)
  })
})

describe('redirect allowlist', () => {
  test('accepts the ChatGPT connector redirect', () => {
    assert.equal(redirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect', ORIGINS), true)
  })

  test('accepts any path on an allowed https origin', () => {
    assert.equal(redirectUriAllowed('https://claude.ai/api/mcp/auth_callback', ORIGINS), true)
  })

  test('rejects a lookalike host', () => {
    assert.equal(redirectUriAllowed('https://chatgpt.com.evil.example/cb', ORIGINS), false)
    assert.equal(redirectUriAllowed('https://evil.example/cb?x=https://chatgpt.com', ORIGINS), false)
  })

  test('rejects a subdomain that was not allowlisted', () => {
    assert.equal(redirectUriAllowed('https://sub.chatgpt.com/cb', ORIGINS), false)
  })

  test('rejects plain http off loopback', () => {
    assert.equal(redirectUriAllowed('http://chatgpt.com/cb', ORIGINS), false)
  })

  test('loopback matches on any port and path', () => {
    assert.equal(redirectUriAllowed('http://localhost:9/cb', ORIGINS), true)
    assert.equal(redirectUriAllowed('http://127.0.0.1:53682/callback', ORIGINS), true)
    assert.equal(redirectUriAllowed('http://localhost/cb', ORIGINS), true)
  })

  test('a non-loopback origin still pins the port', () => {
    const origins = ['https://example.test:8443']
    assert.equal(redirectUriAllowed('https://example.test:8443/cb', origins), true)
    assert.equal(redirectUriAllowed('https://example.test:9443/cb', origins), false)
    assert.equal(redirectUriAllowed('https://example.test/cb', origins), false)
  })

  test('rejects fragments and non-http schemes', () => {
    assert.equal(redirectUriAllowed('https://chatgpt.com/cb#x', ORIGINS), false)
    assert.equal(redirectUriAllowed('javascript:alert(1)', ORIGINS), false)
    assert.equal(redirectUriAllowed('not a url', ORIGINS), false)
  })

  test('isLoopbackHost covers the three spellings', () => {
    assert.equal(isLoopbackHost('localhost'), true)
    assert.equal(isLoopbackHost('127.0.0.1'), true)
    assert.equal(isLoopbackHost('::1'), true)
    assert.equal(isLoopbackHost('example.com'), false)
  })

  test('parseOrigins falls back to the defaults and trims slashes', () => {
    assert.deepEqual(parseOrigins(''), DEFAULT_REDIRECT_ORIGINS)
    assert.deepEqual(parseOrigins(undefined), DEFAULT_REDIRECT_ORIGINS)
    assert.deepEqual(parseOrigins(' https://a.test/ , https://b.test '), ['https://a.test', 'https://b.test'])
  })

  test('allowedClientHosts is the host set of the origins', () => {
    assert.equal(allowedClientHosts(ORIGINS).has('chatgpt.com'), true)
    assert.equal(allowedClientHosts(ORIGINS).has('evil.example'), false)
  })
})

describe('CIMD validation', () => {
  const URL_OK = 'https://chatgpt.com/oauth/client.json'
  const doc = (over: Record<string, any> = {}) => ({
    client_id: URL_OK,
    client_name: 'ChatGPT',
    redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
    token_endpoint_auth_method: 'none',
    ...over,
  })

  test('accepts the ChatGPT document', () => {
    const res = validateClientMetadata(URL_OK, doc(), ORIGINS)
    assert.equal(res.ok, true)
    if (!res.ok) return
    assert.equal(res.metadata.clientId, URL_OK)
    assert.equal(res.metadata.name, 'ChatGPT')
    assert.deepEqual(res.metadata.redirectUris, ['https://chatgpt.com/connector_platform_oauth_redirect'])
  })

  test('accepts the per-connector URL shape', () => {
    const url = 'https://chatgpt.com/oauth/abc123/client.json'
    const res = validateClientMetadata(url, doc({ client_id: url }), ORIGINS)
    assert.equal(res.ok, true)
  })

  test('rejects a document whose client_id is not the URL it came from', () => {
    const res = validateClientMetadata(URL_OK, doc({ client_id: 'https://chatgpt.com/oauth/other.json' }), ORIGINS)
    assert.equal(res.ok, false)
  })

  test('rejects a document served from a host outside the allowlist', () => {
    const url = 'https://evil.example/client.json'
    const res = validateClientMetadata(url, doc({ client_id: url }), ORIGINS)
    assert.equal(res.ok, false)
  })

  test('rejects redirect_uris the allowlist would refuse', () => {
    const res = validateClientMetadata(URL_OK, doc({ redirect_uris: ['https://evil.example/cb'] }), ORIGINS)
    assert.equal(res.ok, false)
  })

  test('rejects missing or empty redirect_uris', () => {
    assert.equal(validateClientMetadata(URL_OK, doc({ redirect_uris: [] }), ORIGINS).ok, false)
    assert.equal(validateClientMetadata(URL_OK, doc({ redirect_uris: undefined }), ORIGINS).ok, false)
  })

  test('rejects a client that only supports an auth method we cannot honour', () => {
    const res = validateClientMetadata(URL_OK, doc({ token_endpoint_auth_method: 'client_secret_post' }), ORIGINS)
    assert.equal(res.ok, false)
  })

  test('accepts the real ChatGPT document: prefers private_key_jwt, supports none', () => {
    // Fetched from https://chatgpt.com/oauth/client.json, trimmed.
    const real = {
      client_id: URL_OK,
      client_uri: 'https://chatgpt.com/',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      client_name: 'ChatGPT',
      jwks_uri: 'https://chatgpt.com/oauth/jwks.json',
    }
    const res = validateClientMetadata(URL_OK, real, ORIGINS)
    assert.equal(res.ok, true)
    if (res.ok) assert.equal(res.metadata.tokenEndpointAuthMethod, 'none')
  })

  test('accepts the plural auth-methods spelling when it includes none', () => {
    const res = validateClientMetadata(URL_OK, doc({
      token_endpoint_auth_method: undefined,
      token_endpoint_auth_methods: ['none'],
    }), ORIGINS)
    assert.equal(res.ok, true)
  })

  test('a document declaring no auth method at all defaults to none', () => {
    const res = validateClientMetadata(URL_OK, doc({ token_endpoint_auth_method: undefined }), ORIGINS)
    assert.equal(res.ok, true)
  })

  test('rejects a non-object document', () => {
    assert.equal(validateClientMetadata(URL_OK, null, ORIGINS).ok, false)
    assert.equal(validateClientMetadata(URL_OK, [doc()], ORIGINS).ok, false)
    assert.equal(validateClientMetadata(URL_OK, 'nope', ORIGINS).ok, false)
  })

  test('falls back to the hostname when the document has no name', () => {
    const res = validateClientMetadata(URL_OK, doc({ client_name: undefined }), ORIGINS)
    assert.equal(res.ok, true)
    if (res.ok) assert.equal(res.metadata.name, 'chatgpt.com')
  })

  test('looksLikeCimd / cimdUrlAcceptable split http from https and hosts', () => {
    assert.equal(looksLikeCimd(URL_OK), true)
    assert.equal(looksLikeCimd('dcr_abc'), false)
    assert.equal(cimdUrlAcceptable(URL_OK, ORIGINS), true)
    assert.equal(cimdUrlAcceptable('http://chatgpt.com/client.json', ORIGINS), false)
    assert.equal(cimdUrlAcceptable('https://evil.example/client.json', ORIGINS), false)
  })
})

describe('scope parsing', () => {
  test('missing scope means the default, not everything', () => {
    assert.deepEqual(parseScope(undefined, SUPPORTED), { ok: true, scopes: ['c4:read'] })
    assert.deepEqual(parseScope('', SUPPORTED), { ok: true, scopes: ['c4:read'] })
    assert.deepEqual(parseScope('   ', SUPPORTED), { ok: true, scopes: ['c4:read'] })
  })

  test('splits on any run of whitespace and dedupes', () => {
    assert.deepEqual(parseScope('c4:read  c4:write', SUPPORTED).scopes, ['c4:read', 'c4:write'])
    assert.deepEqual(parseScope('c4:read c4:read', SUPPORTED).scopes, ['c4:read'])
  })

  test('one unknown scope fails the whole parse', () => {
    const res = parseScope('c4:read admin', SUPPORTED)
    assert.equal(res.ok, false)
    assert.equal(res.unknown, 'admin')
    assert.deepEqual(res.scopes, [])
  })

  test('scopesCover is a subset check, not equality', () => {
    assert.equal(scopesCover(['c4:read', 'c4:write'], ['c4:read']), true)
    assert.equal(scopesCover(['c4:read'], ['c4:write']), false)
    assert.equal(scopesCover([], []), true)
  })

  test('formatScope round-trips', () => {
    assert.equal(formatScope(['c4:read', 'c4:write']), 'c4:read c4:write')
    assert.deepEqual(parseScope(formatScope(SUPPORTED), SUPPORTED).scopes, SUPPORTED)
  })
})

describe('token minting and hashing', () => {
  test('hashToken is sha256 hex and stable', () => {
    const t = 'c4at_example'
    assert.equal(hashToken(t), createHash('sha256').update(t, 'utf8').digest('hex'))
    assert.equal(hashToken(t), hashToken(t))
    assert.match(hashToken(t), /^[0-9a-f]{64}$/)
  })

  test('hashing is not reversible to the prefix', () => {
    assert.equal(hashToken(`${ACCESS_PREFIX}abc`).includes('c4at'), false)
  })

  test('minted secrets carry their prefix and 32 bytes of entropy', () => {
    for (const prefix of [ACCESS_PREFIX, REFRESH_PREFIX, CODE_PREFIX]) {
      const token = mintSecret(prefix)
      assert.equal(token.startsWith(prefix), true)
      const body = token.slice(prefix.length)
      assert.match(body, /^[A-Za-z0-9_-]+$/)
      assert.equal(Buffer.from(body, 'base64url').length, 32)
    }
  })

  test('two mints never collide', () => {
    const seen = new Set(Array.from({ length: 200 }, () => mintSecret(ACCESS_PREFIX)))
    assert.equal(seen.size, 200)
  })

  test('familyIdForCode is a deterministic, well-formed v4 uuid', () => {
    const codeHash = hashToken('c4ac_whatever')
    const id = familyIdForCode(codeHash)
    assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    assert.equal(id, familyIdForCode(codeHash))
    assert.notEqual(id, familyIdForCode(hashToken('c4ac_other')))
  })

  test('safeEqual compares content, not length only', () => {
    assert.equal(safeEqual('abc', 'abc'), true)
    assert.equal(safeEqual('abc', 'abd'), false)
    assert.equal(safeEqual('abc', 'abcd'), false)
    assert.equal(safeEqual('', ''), true)
  })
})

describe('login return_to', () => {
  test('keeps an authorize path with its query', () => {
    assert.equal(safeReturnTo('/oauth/authorize?client_id=x&state=y'), '/oauth/authorize?client_id=x&state=y')
    assert.equal(safeReturnTo('/oauth/authorize'), '/oauth/authorize')
  })

  test('keeps any same-origin path, so a login can return to the app', () => {
    assert.equal(safeReturnTo('/settings'), '/settings')
    assert.equal(safeReturnTo('/tasks?view=agenda'), '/tasks?view=agenda')
    assert.equal(safeReturnTo('/'), '/')
  })

  test('drops anything that could leave the origin or loop', () => {
    assert.equal(safeReturnTo('https://evil.example/'), null)
    assert.equal(safeReturnTo('//evil.example/'), null)
    assert.equal(safeReturnTo('/\\\\evil.example/'), null)
    assert.equal(safeReturnTo('/evil.example:443/x'), null)
    assert.equal(safeReturnTo(undefined), null)
    assert.equal(safeReturnTo(''), null)
    assert.equal(safeReturnTo('settings'), null)
    assert.equal(safeReturnTo('/oauth/authorize\r\nLocation: x'), null)
    assert.equal(safeReturnTo('/oauth/login'), null)
    assert.equal(safeReturnTo('/oauth/login/google?x=1'), null)
    assert.equal(safeReturnTo('/oauth/logout'), null)
    assert.equal(safeReturnTo('/' + 'a'.repeat(3000)), null)
  })
})
