/**
 * The scaffold is the template `npx handroll scaffold` drops into a new Nuxt
 * app, so what it writes is the product. A missing route file is a connector
 * that silently cannot discover the server, which is exactly the class of
 * failure that takes an afternoon to find.
 */
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { scaffold, scaffoldFiles } from '../dist/cli/index.js'

const EXPECTED = [
  'server/auth.ts',
  'server/routes/oauth/authorize.get.ts',
  'server/routes/oauth/consent.post.ts',
  'server/routes/oauth/login.get.ts',
  'server/routes/oauth/login.post.ts',
  'server/routes/oauth/logout.post.ts',
  'server/routes/oauth/register.ts',
  'server/routes/oauth/revoke.ts',
  'server/routes/oauth/token.ts',
  'server/routes/oauth/whoami.get.ts',
  'server/routes/oauth/jwks.json.get.ts',
  'server/routes/oauth/userinfo.ts',
  'server/routes/oauth/end_session.ts',
  'server/routes/.well-known/oauth-authorization-server.ts',
  'server/routes/.well-known/oauth-authorization-server/mcp.ts',
  'server/routes/.well-known/oauth-protected-resource.ts',
  'server/routes/.well-known/oauth-protected-resource/mcp.ts',
  'server/routes/.well-known/openid-configuration.ts',
  'server/routes/.well-known/openid-configuration/mcp.ts',
  'migrations/auth.sql',
  '.env.example',
  'server/routes/oauth/login/google.get.ts',
  'server/routes/oauth/login/google/callback.get.ts',
]

function fresh(): string {
  return mkdtempSync(join(tmpdir(), 'handroll-scaffold-'))
}

describe('scaffold', () => {
  test('writes every file a Nuxt app needs', () => {
    const dir = fresh()
    const result = scaffold({ dir })

    assert.deepEqual([...result.written].sort(), [...EXPECTED].sort())
    assert.deepEqual(result.skipped, [])
    for (const rel of EXPECTED) {
      assert.equal(existsSync(join(dir, rel)), true, `missing ${rel}`)
    }
  })

  test('scaffoldFiles lists what scaffold would write', () => {
    assert.deepEqual([...scaffoldFiles()].sort(), [...EXPECTED].sort())
  })

  test('each route file is a one-liner bound to a real handler', () => {
    const dir = fresh()
    scaffold({ dir })

    const handlers = new Set([
      'authorize', 'consent', 'token', 'register', 'revoke', 'loginPage', 'loginSubmit',
      'logout', 'whoami', 'googleStart', 'googleCallback',
      'authorizationServerMetadata', 'protectedResourceMetadata',
      'openidConfiguration', 'jwks', 'userinfo', 'endSession',
    ])
    const routes = EXPECTED.filter(f => f.includes('/routes/'))
    assert.equal(routes.length, 20)

    for (const rel of routes) {
      const body = readFileSync(join(dir, rel), 'utf8')
      const named = /export default auth\.handlers\.(\w+)/.exec(body)?.[1]
      assert.ok(named, `${rel} does not export a handler`)
      assert.ok(handlers.has(named!), `${rel} names an unknown handler: ${named}`)
      // The relative import has to climb back out to server/auth.
      const up = /from '((?:\.\.\/)+)auth'/.exec(body)?.[1]
      assert.ok(up, `${rel} has no import of server/auth`)
      const depth = rel.slice('server/'.length).split('/').length - 1
      assert.equal(up!.length / 3, depth, `${rel} climbs the wrong number of directories`)
    }
  })

  test('the wiring module calls createAuth and re-exports the gates', () => {
    const dir = fresh()
    scaffold({ dir })
    const body = readFileSync(join(dir, 'server/auth.ts'), 'utf8')

    assert.match(body, /import \{ createAuth \} from 'auth-handroll'/)
    assert.match(body, /createPostgresStore/)
    assert.match(body, /createUi/)
    for (const gate of ['requireBearer', 'requireSession', 'getSession', 'readSession']) {
      assert.match(body, new RegExp(`export const ${gate} = auth\\.${gate}`))
    }
  })

  test('the migration it writes is the one the package ships', () => {
    const dir = fresh()
    scaffold({ dir })
    const sql = readFileSync(join(dir, 'migrations/auth.sql'), 'utf8')
    assert.match(sql, /CREATE SCHEMA IF NOT EXISTS auth;/)
    // Idempotent by construction: every object is created conditionally.
    const creates = sql.match(/^CREATE (TABLE|INDEX|SCHEMA|EXTENSION)/gm) ?? []
    const conditional = sql.match(/^CREATE (TABLE|INDEX|SCHEMA|EXTENSION) IF NOT EXISTS/gm) ?? []
    assert.equal(creates.length, conditional.length)
    // Same for the OIDC columns bolted onto the original tables.
    const alters = sql.match(/^ALTER TABLE \S+ ADD COLUMN/gm) ?? []
    const conditionalAlters = sql.match(/^ALTER TABLE \S+ ADD COLUMN IF NOT EXISTS/gm) ?? []
    assert.ok(alters.length > 0)
    assert.equal(alters.length, conditionalAlters.length)
    assert.match(sql, /CREATE TABLE IF NOT EXISTS auth\.signing_keys/)
  })

  test('.env.example names every required variable', () => {
    const dir = fresh()
    scaffold({ dir })
    const env = readFileSync(join(dir, '.env.example'), 'utf8')
    for (const key of ['NUXT_AUTH_ISSUER', 'NUXT_AUTH_RESOURCE', 'NUXT_AUTH_SESSION_SECRET', 'DATABASE_URL']) {
      assert.match(env, new RegExp(`^${key}=`, 'm'))
    }
  })

  test('--no-google leaves the federated routes out', () => {
    const dir = fresh()
    const result = scaffold({ dir, google: false })
    assert.equal(result.written.some(f => f.includes('google')), false)
    assert.equal(existsSync(join(dir, 'server/routes/oauth/login/google.get.ts')), false)
    // The rest is still there.
    assert.equal(existsSync(join(dir, 'server/routes/oauth/token.ts')), true)
  })

  test('an existing file is kept unless force is set', () => {
    const dir = fresh()
    mkdirSync(join(dir, 'server'), { recursive: true })
    writeFileSync(join(dir, 'server/auth.ts'), '// mine\n', 'utf8')

    const first = scaffold({ dir })
    assert.ok(first.skipped.includes('server/auth.ts'))
    assert.equal(readFileSync(join(dir, 'server/auth.ts'), 'utf8'), '// mine\n')

    const second = scaffold({ dir, force: true })
    assert.deepEqual(second.skipped, [])
    assert.notEqual(readFileSync(join(dir, 'server/auth.ts'), 'utf8'), '// mine\n')
  })
})
