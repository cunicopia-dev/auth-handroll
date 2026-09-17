/**
 * The standalone server is a route table. A path that 404s is a connector that
 * cannot discover the server, or a login page nobody can reach, and neither
 * failure announces itself — so the test is: start the real app against a stub
 * store, ask for every route, and insist that none of them is missing.
 *
 * Nothing here talks to a database. The stub answers "no such row" to
 * everything except the signing keys, which it keeps in memory because the
 * JWKS endpoint mints one on first use.
 */
import { test, describe, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer as createNodeServer } from 'node:http'

import { createServer, resourcePathOf, routeTable } from '../dist/index.js'

const SECRET = 'b'.repeat(64)

/** A Store that answers nothing, except the key table it has to keep. */
function stubStore(opts: { ping?: () => Promise<void> } = {}): any {
  const keys: any[] = []
  const nothing = async () => null
  return {
    ping: opts.ping ?? (async () => {}),
    close: async () => {},

    getUserByUsername: nothing,
    getUserById: nothing,
    getTotp: nothing,
    consumeTotpStep: async () => false,
    recordLoginAttempt: async () => {},
    countRecentFailures: async () => ({ byUsername: 0, byIp: 0 }),
    listActiveUsers: async () => [],
    getFederatedIdentity: nothing,
    listFederatedIdentities: async () => [],
    upsertFederatedIdentity: async () => {},

    createSession: async () => { throw new Error('stub store cannot create sessions') },
    getSessionByTokenHash: nothing,
    touchSession: async () => {},
    revokeSessionByTokenHash: nothing,

    getClient: nothing,
    upsertClient: async () => { throw new Error('stub store cannot register clients') },
    countRecentRegistrations: async () => 0,

    getConsent: nothing,
    upsertConsent: async () => {},

    insertCode: async () => {},
    consumeCode: nothing,
    codeExists: async () => false,

    insertToken: async () => { throw new Error('stub store cannot mint tokens') },
    getTokenByHash: nothing,
    revokeToken: async () => false,
    revokeFamily: async () => 0,
    touchToken: async () => {},

    listSigningKeys: async () => keys.slice(),
    insertSigningKey: async (row: any) => {
      const record = { ...row, createdAt: new Date(), retiredAt: null }
      keys.push(record)
      return record
    },
    markSigningKeyCurrent: async (kid: string) => {
      for (const k of keys) k.isCurrent = k.kid === kid
    },
    retireSigningKey: async () => {},

    logEvent: async () => {},
    countRecentEvents: async () => 0,
  }
}

const OPTIONS = {
  issuer: 'http://127.0.0.1',
  resource: 'http://127.0.0.1/mcp',
  sessionSecret: SECRET,
  scopes: [{ name: 'demo:read', description: 'Read demo data' }],
  google: {
    clientId: 'stub.apps.googleusercontent.com',
    clientSecret: 'stub-secret',
    allowedEmails: 'kc@example.com',
  },
}

describe('resourcePathOf', () => {
  test('a resource under the issuer has a local path', () => {
    assert.equal(resourcePathOf('https://a.example', 'https://a.example/mcp'), '/mcp')
    assert.equal(resourcePathOf('https://a.example', 'https://a.example/api/mcp'), '/api/mcp')
  })

  test('a resource that is the issuer, elsewhere, or missing has none', () => {
    assert.equal(resourcePathOf('https://a.example', 'https://a.example'), null)
    assert.equal(resourcePathOf('https://a.example', 'https://a.example/'), null)
    assert.equal(resourcePathOf('https://a.example', 'https://b.example/mcp'), null)
    assert.equal(resourcePathOf('https://a.example', ''), null)
  })
})

describe('routeTable', () => {
  test('without a resource path there are no suffixed documents and no resource route', () => {
    const paths = routeTable({ resourcePath: null }).map(r => r.path)
    assert.ok(paths.includes('/.well-known/oauth-authorization-server'))
    assert.ok(paths.includes('/.well-known/oauth-protected-resource'))
    assert.equal(paths.some(p => p.startsWith('/.well-known/oauth-authorization-server/')), false)
    assert.equal(paths.includes('/mcp'), false)
  })

  test('with one, both spellings of all three documents are served', () => {
    const paths = routeTable({ resourcePath: '/mcp' }).map(r => r.path)
    for (const doc of ['oauth-authorization-server', 'openid-configuration', 'oauth-protected-resource']) {
      assert.ok(paths.includes(`/.well-known/${doc}`), doc)
      assert.ok(paths.includes(`/.well-known/${doc}/mcp`), `${doc}/mcp`)
    }
    assert.ok(paths.includes('/mcp'))
  })

  test('the built-in resource can be turned off for an app that owns that path', () => {
    const paths = routeTable({ resourcePath: '/mcp', builtinResource: false }).map(r => r.path)
    assert.equal(paths.includes('/mcp'), false)
    assert.ok(paths.includes('/.well-known/oauth-protected-resource/mcp'))
  })

  test('it is the same map the scaffold writes into a Nuxt app', () => {
    const paths = new Set(routeTable({ resourcePath: '/mcp' }).map(r => r.path))
    for (const path of [
      '/oauth/authorize', '/oauth/consent', '/oauth/token', '/oauth/register', '/oauth/revoke',
      '/oauth/login', '/oauth/logout', '/oauth/whoami', '/oauth/jwks.json', '/oauth/userinfo',
      '/oauth/end_session', '/oauth/login/google', '/oauth/login/google/callback',
    ]) {
      assert.ok(paths.has(path), path)
    }
  })
})

describe('the app answers every route it mounts', () => {
  let server: ReturnType<typeof createServer>
  let base = ''
  let node: any

  before(async () => {
    server = createServer({ ...OPTIONS, store: stubStore() } as any)
    node = await server.listen({ host: '127.0.0.1', port: 0 })
    base = `http://127.0.0.1:${node.address().port}`
  })

  after(async () => {
    await server.close()
  })

  test('no mounted route is a 404', async () => {
    for (const row of server.routes) {
      const methods = row.method === 'ALL' ? ['GET', 'POST'] : [row.method]
      for (const method of methods) {
        const res = await fetch(`${base}${row.path}`, {
          method,
          redirect: 'manual',
          ...(method === 'POST'
            ? { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: '' }
            : {}),
        })
        assert.notEqual(res.status, 404, `${method} ${row.path} is a 404`)
        assert.notEqual(res.status, 500, `${method} ${row.path} is a 500`)
      }
    }
  })

  test('an unmounted path is still a 404, so the table is the whole surface', async () => {
    const res = await fetch(`${base}/oauth/nope`, { redirect: 'manual' })
    assert.equal(res.status, 404)
  })

  test('/healthz is 200 and unauthenticated when the store answers', async () => {
    const res = await fetch(`${base}/healthz`)
    assert.equal(res.status, 200)
    assert.deepEqual(await res.json(), { ok: true, store: 'up' })
    assert.equal(res.headers.get('cache-control'), 'no-store')
  })

  test('/ sends a browser to the login page', async () => {
    const res = await fetch(`${base}/`, { redirect: 'manual' })
    assert.equal(res.status, 302)
    assert.equal(res.headers.get('location'), '/oauth/login')
  })

  test('the login page renders', async () => {
    const res = await fetch(`${base}/oauth/login`)
    assert.equal(res.status, 200)
    const body = await res.text()
    assert.match(body, /<form/)
    assert.match(body, /Continue with Google/)
  })

  test('security headers are on every response', async () => {
    const res = await fetch(`${base}/oauth/login`)
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff')
    assert.equal(res.headers.get('x-frame-options'), 'DENY')
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer')
  })

  test('the metadata documents override no-store, because they only change on deploy', async () => {
    const res = await fetch(`${base}/.well-known/oauth-authorization-server`)
    assert.equal(res.status, 200)
    const doc = await res.json() as any
    assert.equal(doc.issuer, 'http://127.0.0.1')
    assert.equal(doc.token_endpoint, 'http://127.0.0.1/oauth/token')
    assert.match(res.headers.get('cache-control') ?? '', /max-age=300/)
  })

  test('both spellings of the protected resource document are the same document', async () => {
    const bare = await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json()
    const suffixed = await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json()
    assert.deepEqual(bare, suffixed)
    assert.equal((bare as any).resource, 'http://127.0.0.1/mcp')
  })

  test('the built-in resource challenges an unauthenticated call', async () => {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    })
    assert.equal(res.status, 401)
    assert.match(res.headers.get('www-authenticate') ?? '', /resource_metadata="http:\/\/127\.0\.0\.1\/\.well-known\/oauth-protected-resource"/)
  })

  test('a bad token on the resource is a 401 that says why', async () => {
    const res = await fetch(`${base}/mcp`, { headers: { authorization: 'Bearer c4at_nope' } })
    assert.equal(res.status, 401)
    assert.match(res.headers.get('www-authenticate') ?? '', /error="invalid_token"/)
  })

  test('a good token gets the claims back; a token without the scope gets 403', async () => {
    const store = stubStore()
    const token = (scopes: string[]) => ({
      id: 'tok_1',
      userId: 'usr_1',
      clientId: 'cli_1',
      kind: 'access',
      scopes,
      resource: 'http://127.0.0.1/mcp',
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
      lastUsedAt: new Date(),
    })
    let scopes = ['demo:read']
    store.getTokenByHash = async () => token(scopes)
    store.getUserById = async () => ({ id: 'usr_1', username: 'kc', disabled: false, createdAt: new Date(), email: null, name: null, passwordHash: 'x' })

    const server = createServer({ ...OPTIONS, store } as any)
    try {
      const listening: any = await server.listen({ host: '127.0.0.1', port: 0 })
      const url = `http://127.0.0.1:${listening.address().port}/mcp`

      const good = await fetch(url, { headers: { authorization: 'Bearer c4at_good' } })
      assert.equal(good.status, 200)
      const body = await good.json() as any
      assert.equal(body.sub, 'usr_1')
      assert.equal(body.username, 'kc')
      assert.equal(body.scope, 'demo:read')

      scopes = ['profile']
      const short = await fetch(url, { headers: { authorization: 'Bearer c4at_good' } })
      assert.equal(short.status, 403)
      assert.match(short.headers.get('www-authenticate') ?? '', /error="insufficient_scope"/)
    }
    finally {
      await server.close()
    }
  })

  test('the JWKS mints a key on first use and publishes only public halves', async () => {
    const res = await fetch(`${base}/oauth/jwks.json`)
    assert.equal(res.status, 200)
    const doc = await res.json() as any
    assert.equal(doc.keys.length, 1)
    assert.equal(doc.keys[0].crv, 'P-256')
    assert.equal(doc.keys[0].d, undefined)
  })

  test('a method a route does not take is a 405, not a 404', async () => {
    const res = await fetch(`${base}/oauth/whoami`, { method: 'DELETE' })
    assert.equal(res.status, 405)
  })
})

describe('/healthz when the store is down', () => {
  test('503, and the reason stays out of the body', async () => {
    const errors: string[] = []
    const realError = console.error
    console.error = (line: string) => { errors.push(String(line)) }

    const server = createServer({
      ...OPTIONS,
      store: stubStore({ ping: async () => { throw new Error('connect ECONNREFUSED 10.0.0.9:5432') } }),
    } as any)
    try {
      const node: any = await server.listen({ host: '127.0.0.1', port: 0 })
      const res = await fetch(`http://127.0.0.1:${node.address().port}/healthz`)
      assert.equal(res.status, 503)
      assert.deepEqual(await res.json(), { ok: false, store: 'down' })
      assert.ok(errors.some(l => l.includes('ECONNREFUSED')), 'the reason belongs in the log')
    }
    finally {
      console.error = realError
      await server.close()
    }
  })
})

describe('without a resource', () => {
  test('tokens bind to the issuer and nothing resource-shaped is mounted', async () => {
    const server = createServer({
      ...OPTIONS,
      resource: 'http://127.0.0.1',
      store: stubStore(),
    } as any)
    try {
      const node: any = await server.listen({ host: '127.0.0.1', port: 0 })
      const base = `http://127.0.0.1:${node.address().port}`
      assert.equal(server.routes.some(r => r.handler === 'resource'), false)
      const suffixed = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)
      assert.equal(suffixed.status, 404)
      const bare = await fetch(`${base}/.well-known/oauth-protected-resource`)
      assert.equal(bare.status, 200)
      assert.equal(((await bare.json()) as any).resource, 'http://127.0.0.1')
    }
    finally {
      await server.close()
    }
  })
})

describe('trust proxy', () => {
  async function ipSeenBy(trustProxy: boolean): Promise<string | null> {
    let seen: string | null | undefined
    const store = stubStore()
    store.logEvent = async (event: any) => {
      if (event.kind === 'bearer_missing') seen = event.ip ?? null
    }
    const server = createServer({ ...OPTIONS, store, trustProxy } as any)
    try {
      const node: any = await server.listen({ host: '127.0.0.1', port: 0 })
      await fetch(`http://127.0.0.1:${node.address().port}/oauth/whoami`, {
        headers: { 'x-forwarded-for': '203.0.113.7' },
      })
      return seen ?? null
    }
    finally {
      await server.close()
    }
  }

  test('X-Forwarded-For is believed only when it is turned on', async () => {
    assert.equal(await ipSeenBy(true), '203.0.113.7')
    const untrusted = await ipSeenBy(false)
    assert.notEqual(untrusted, '203.0.113.7')
    assert.match(String(untrusted), /127\.0\.0\.1|::1|::ffff:127/)
  })
})
