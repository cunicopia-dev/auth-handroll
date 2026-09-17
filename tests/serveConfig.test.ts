/**
 * `handroll serve` reads its whole configuration from the environment, which
 * means the environment is an input format like any other and a bad value has
 * to produce a sentence a human can act on. These tests are that contract:
 * every required variable, named in its own error, and every parser that turns
 * a string into something structured.
 */
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'

import { loadServeConfig, parseScopes, ServeConfigError } from '../dist/cli/index.js'

const SECRET = 'a'.repeat(64)

/** The smallest environment that boots. */
function base(extra: Record<string, string> = {}): Record<string, string> {
  return {
    HANDROLL_ISSUER: 'https://auth.example.com',
    HANDROLL_SESSION_SECRET: SECRET,
    HANDROLL_DATABASE_URL: 'postgres://u:p@db:5432/app',
    ...extra,
  }
}

function failsWith(env: Record<string, string | undefined>, needle: string): void {
  assert.throws(
    () => loadServeConfig(env),
    (err: unknown) => {
      assert.ok(err instanceof ServeConfigError, `expected ServeConfigError, got ${err}`)
      assert.ok(
        (err as Error).message.includes(needle),
        `expected the message to name ${needle}, got: ${(err as Error).message}`,
      )
      return true
    },
  )
}

describe('loadServeConfig — the required three', () => {
  test('the minimum environment resolves', () => {
    const cfg = loadServeConfig(base())
    assert.equal(cfg.issuer, 'https://auth.example.com')
    assert.equal(cfg.resource, '')
    assert.equal(cfg.schema, 'auth')
    assert.equal(cfg.host, '0.0.0.0')
    assert.equal(cfg.port, 8788)
    assert.equal(cfg.sessionDays, 7)
    assert.equal(cfg.trustProxy, false)
    assert.equal(cfg.skipMigrate, false)
    assert.deepEqual(cfg.scopes, [])
  })

  test('a missing issuer names HANDROLL_ISSUER', () => {
    const env = base()
    delete (env as any).HANDROLL_ISSUER
    failsWith(env, 'HANDROLL_ISSUER')
  })

  test('a missing secret names HANDROLL_SESSION_SECRET', () => {
    const env = base()
    delete (env as any).HANDROLL_SESSION_SECRET
    failsWith(env, 'HANDROLL_SESSION_SECRET')
  })

  test('a short secret says how short it is', () => {
    failsWith(base({ HANDROLL_SESSION_SECRET: 'too-short' }), 'at least 32 characters')
  })

  test('a missing database url names HANDROLL_DATABASE_URL', () => {
    const env = base()
    delete (env as any).HANDROLL_DATABASE_URL
    failsWith(env, 'HANDROLL_DATABASE_URL')
  })

  test('a database url that is not postgres is refused', () => {
    failsWith(base({ HANDROLL_DATABASE_URL: 'mysql://u:p@db/app' }), 'postgres://')
  })

  test('HANDROLL_DB_URL and DATABASE_URL still work, so one env file serves both commands', () => {
    const env = base()
    delete (env as any).HANDROLL_DATABASE_URL
    assert.equal(loadServeConfig({ ...env, HANDROLL_DB_URL: 'postgres://u@db/x' }).databaseUrl, 'postgres://u@db/x')
    assert.equal(loadServeConfig({ ...env, DATABASE_URL: 'postgres://u@db/y' }).databaseUrl, 'postgres://u@db/y')
  })

  test('NUXT_AUTH_SESSION_SECRET is accepted, so an embedded app can be lifted out as is', () => {
    const env = base()
    delete (env as any).HANDROLL_SESSION_SECRET
    assert.equal(loadServeConfig({ ...env, NUXT_AUTH_SESSION_SECRET: SECRET }).sessionSecret, SECRET)
  })
})

describe('loadServeConfig — the issuer', () => {
  test('a trailing slash is dropped, because every discovery URL is built from it', () => {
    assert.equal(loadServeConfig(base({ HANDROLL_ISSUER: 'https://auth.example.com/' })).issuer, 'https://auth.example.com')
  })

  test('http is refused off loopback', () => {
    failsWith(base({ HANDROLL_ISSUER: 'http://auth.example.com' }), 'must be https')
  })

  test('http on loopback is allowed, with a warning', () => {
    const cfg = loadServeConfig(base({ HANDROLL_ISSUER: 'http://127.0.0.1:8788' }))
    assert.equal(cfg.issuer, 'http://127.0.0.1:8788')
    assert.ok(cfg.warnings.some(w => w.includes('Secure')))
  })

  test('a non-URL is refused', () => {
    failsWith(base({ HANDROLL_ISSUER: 'auth.example.com' }), 'absolute URL')
  })

  test('a query string is refused', () => {
    failsWith(base({ HANDROLL_ISSUER: 'https://auth.example.com/?x=1' }), 'no query or fragment')
  })
})

describe('loadServeConfig — the rest', () => {
  test('the resource is kept verbatim, minus the trailing slash', () => {
    assert.equal(loadServeConfig(base({ HANDROLL_RESOURCE: 'https://auth.example.com/mcp/' })).resource, 'https://auth.example.com/mcp')
  })

  test('a bad schema name is refused before it reaches SQL', () => {
    failsWith(base({ HANDROLL_DB_SCHEMA: 'drop table; --' }), 'HANDROLL_DB_SCHEMA')
  })

  test('the port must be a port', () => {
    failsWith(base({ HANDROLL_PORT: '0' }), 'HANDROLL_PORT')
    failsWith(base({ HANDROLL_PORT: 'eighty' }), 'HANDROLL_PORT')
    assert.equal(loadServeConfig(base({ HANDROLL_PORT: '9000' })).port, 9000)
  })

  test('session days is bounded', () => {
    failsWith(base({ HANDROLL_SESSION_DAYS: '-1' }), 'HANDROLL_SESSION_DAYS')
    failsWith(base({ HANDROLL_SESSION_DAYS: '4000' }), 'HANDROLL_SESSION_DAYS')
    assert.equal(loadServeConfig(base({ HANDROLL_SESSION_DAYS: '30' })).sessionDays, 30)
  })

  test('the accent must be a colour', () => {
    failsWith(base({ HANDROLL_ACCENT: 'teal' }), 'HANDROLL_ACCENT')
    assert.equal(loadServeConfig(base({ HANDROLL_ACCENT: '#4ECDC4' })).accent, '#4ECDC4')
  })

  test('HANDROLL_TRUST_PROXY takes the usual spellings of yes', () => {
    for (const value of ['1', 'true', 'yes', 'on', 'TRUE']) {
      assert.equal(loadServeConfig(base({ HANDROLL_TRUST_PROXY: value })).trustProxy, true, value)
    }
    for (const value of ['0', 'false', '', 'no']) {
      assert.equal(loadServeConfig(base({ HANDROLL_TRUST_PROXY: value })).trustProxy, false, value)
    }
  })

  test('an https issuer with no trusted proxy warns, because that is the cookie bug', () => {
    const cfg = loadServeConfig(base())
    assert.ok(cfg.warnings.some(w => w.includes('HANDROLL_TRUST_PROXY')))
    assert.equal(loadServeConfig(base({ HANDROLL_TRUST_PROXY: '1' })).warnings.some(w => w.includes('HANDROLL_TRUST_PROXY')), false)
  })

  test('half-configured Google warns rather than failing: the routes just stay 404', () => {
    const cfg = loadServeConfig(base({ HANDROLL_GOOGLE_CLIENT_ID: 'id.apps.googleusercontent.com' }))
    assert.ok(cfg.warnings.some(w => w.includes('Google')))
  })

  test('branding defaults to something legible', () => {
    const cfg = loadServeConfig(base())
    assert.equal(cfg.brand, 'HR')
    assert.equal(cfg.product, 'Account')
    assert.equal(cfg.tagline, 'auth.example.com')
    assert.equal(cfg.totpIssuer, 'Account')
  })

  test('the TOTP issuer follows the product name unless it is set', () => {
    assert.equal(loadServeConfig(base({ HANDROLL_PRODUCT: 'Console' })).totpIssuer, 'Console')
    assert.equal(loadServeConfig(base({ HANDROLL_PRODUCT: 'Console', HANDROLL_TOTP_ISSUER: 'ACME' })).totpIssuer, 'ACME')
  })
})

describe('parseScopes', () => {
  test('empty means "use handroll\'s defaults"', () => {
    assert.deepEqual(parseScopes(''), [])
    assert.deepEqual(parseScopes(undefined), [])
  })

  test('the short form keeps a namespaced name whole', () => {
    assert.deepEqual(parseScopes('demo:read:Read demo data,demo:write:Write demo data'), [
      { name: 'demo:read', description: 'Read demo data' },
      { name: 'demo:write', description: 'Write demo data' },
    ])
  })

  test('a bare name is its own description', () => {
    assert.deepEqual(parseScopes('read,write'), [
      { name: 'read', description: 'read' },
      { name: 'write', description: 'write' },
    ])
  })

  test('a one-word description still works', () => {
    assert.deepEqual(parseScopes('read:Read'), [{ name: 'read', description: 'Read' }])
  })

  test('JSON array form', () => {
    assert.deepEqual(parseScopes('[{"name":"a:b","description":"A thing, with a comma"}]'), [
      { name: 'a:b', description: 'A thing, with a comma' },
    ])
  })

  test('JSON object form', () => {
    assert.deepEqual(parseScopes('{"a:b":"A thing"}'), [{ name: 'a:b', description: 'A thing' }])
  })

  test('JSON that does not parse says so', () => {
    assert.throws(() => parseScopes('[{"name":'), /HANDROLL_SCOPES/)
  })

  test('an entry with no name is refused', () => {
    assert.throws(() => parseScopes('[{"description":"orphan"}]'), /needs a "name"/)
  })
})
