import { expect, test } from 'bun:test'
import { mkdtempSync, rmSync, truncateSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { OAuthCallbackError, OAuthResponseError, TokenRevokedError } from '@atcute/oauth-node-client'
import { main } from '../atmo'
import { execute, lock, login } from '../auth'
import { createAtmo, describe } from '../sdk'
import { alice, world } from './world'

const collection = 'app.example.note'

test('first sign-in client refusals are not reported as expired sessions', async () => {
  for (const code of ['invalid_client', 'unauthorized_client']) {
    const w = world()
    const connect = w.ctx.connect
    w.ctx.connect = (...args) => ({
      ...connect(...args),
      async authorize() { throw new OAuthResponseError(new Response(null, { status: 400 }), code, 'SECRET') },
    })
    expect(await login(w.ctx, alice).catch(describe)).toBe(`Sign-in failed: ${code}.`)
    expect(w.items.has(`session:${alice}`)).toBeFalse()
  }
  expect(describe(new OAuthResponseError(new Response(), 'invalid_grant', 'SECRET'))).toContain('Session expired')
})

test('safe sign-in, timeout, lookup and validation diagnostics', async () => {
  expect(describe(new TokenRevokedError('SECRET'))).toContain('Run atmo login')
  expect(describe(new OAuthResponseError(new Response(), 'invalid_scope', 'SECRET'))).toBe('Sign-in failed: invalid_scope.')
  expect(describe(new OAuthCallbackError('access_denied', 'SECRET', 'state'))).toBe('Sign-in failed: access_denied.')
  expect(describe(new OAuthCallbackError('SECRET'))).not.toContain('SECRET')
  expect(describe(new DOMException('SECRET', 'TimeoutError'))).toContain('Timed out')
  const { ctx } = world()
  const error = (name: string, input: unknown) => execute(ctx, name, input).then(() => 'success', describe)
  expect(await error('resolve_identity', { actor: 'missing.test' })).toContain('resolve handle or DID')
  expect(await error('get_lexicon', { nsid: 'app.example.missing' })).toContain('resolve lexicon')
  expect(await error('tid', { SECRET: 'SECRET' })).toBe('Invalid arguments: input: unexpected field; check the tool schema')
  expect(await error('list_records', { collection: 'SECRET', limit: 1000 })).toMatch(/collection: an NSID; limit: .*100/)
  expect(await error('xrpc_query', { nsid: collection, params: { SECRET: {} } })).not.toContain('SECRET')
  expect(await error('apply_writes', { writes: [{ $type: 'SECRET' }] })).toMatch(/writes.0.\$type: .*Deletes are disabled/)
})

test('CLI file arguments, pre-approval, upload and size limits use the mock vault and PDS', async () => {
  const dir = mkdtempSync(`${tmpdir()}/atmo-input-`)
  try {
    const w = world()
    const cli = (...args: string[]) => main(args, () => w.ctx)
    const file = `${dir}/blob.png`, input = `${dir}/args.json`
    await Bun.write(input, JSON.stringify({ collection, record: { text: 'hello' } }))
    await cli('login', alice, '--for', 'create_record', `@${input}`)
    await cli('--as', alice, 'call', 'create_record', `@${input}`)
    expect(w.state.consents.length).toBe(1)
    await Bun.write(file, new Uint8Array([0]))
    await cli('--as', alice, 'upload', file)
    expect(w.methods().at(-1)).toBe('com.atproto.repo.uploadBlob')
    expect(w.scope(`session:${alice}`)).toContain('blob:image/png')
    await expect(cli('call', 'tid', '{SECRET')).rejects.toThrow('Invalid JSON argument')
    await expect(cli('login', '--for', 'tid', '-', '--for', 'tid', '-')).rejects.toThrow('stdin only once')
    await expect(cli('create', collection, `@${dir}/missing`)).rejects.toThrow('Cannot read input')
    truncateSync(file, 8 * 1024 ** 2 + 1)
    await expect(cli('upload', file)).rejects.toThrow('exceeds 5 MiB')
    await expect(cli('scopes', 'tid', `@${file}`)).rejects.toThrow('exceeds 8 MiB')
  } finally { rmSync(dir, { recursive: true }) }
})

test('SDK serializes across instances, recovers from errors and waits for brief SQLite contention', async () => {
  const dir = mkdtempSync(`${tmpdir()}/atmo-sdk-`)
  try {
    const w = world(), ctx = { ...w.ctx, lockPath: `${dir}/lock` }
    await login(ctx, alice)
    const a = createAtmo({ as: alice }, ctx), b = createAtmo({ as: alice }, ctx)
    const held = lock(ctx.lockPath)
    const first = a.permissions()
    setTimeout(() => held.close(), 100)
    expect((await first).did).toBe(alice)
    const args = { collection, record: {} }
    // Pin both accounts first so a credential-free call could bypass a busy SQLite lock.
    await b.did()
    const order: string[] = []
    const calls = await Promise.allSettled([
      a.tool.create_record(args).then(() => order.push('write')), b.tool.tid({}).then(() => order.push('tid')),
      b.tool.create_record(args), a.tool.create_record({ ...args, collection: 'bad' }),
      a.call('create_record', args), b.accounts(), a.permissions(),
    ])
    expect(order).toEqual(['write', 'tid'])
    expect(calls.map(c => c.status)).toEqual(['fulfilled', 'fulfilled', 'fulfilled', 'rejected', 'fulfilled', 'fulfilled', 'fulfilled'])
    expect(w.records.size).toBe(3)
    expect(w.state.consents.length).toBe(2)
  } finally { rmSync(dir, { recursive: true }) }
})

test('missing browser opener: the one-time URL is only shown in interactive CLI mode', () => {
  for (const terminal of [false, true]) {
    const p = Bun.spawnSync([process.execPath, '-e', `
      import { context } from './auth'
      import { describe } from './core'
      await context({ terminal: ${terminal} }).open('https://example.invalid/?k=SECRET', AbortSignal.timeout(1000))
        .catch(e => console.error(describe(e)))
    `], { env: { PATH: '/nonexistent' }, timeout: 5000 })
    expect(p.exitCode).toBe(0)
    expect(p.stdout.length).toBe(0)
    expect(p.stderr.toString()).toContain('Cannot open a browser')
    expect(p.stderr.toString().includes('SECRET')).toBe(terminal)
  }
})
