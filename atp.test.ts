import { expect, test } from 'bun:test'
import { buildPublicClientMetadata, type StoredSession } from '@atcute/oauth-node-client'
import { command } from './atp'
import { active, plan } from './auth'
import { operation, result, tools } from './tools'

const did = 'did:plc:z72i7hdynmk6r22z27h6tvur'
const collection = 'app.bsky.feed.post'
const service = 'did:web:api.bsky.app#bsky_appview'
const create = `repo?collection=${collection}&action=create`
const session = (scope: string) => ({ tokenSet: { sub: did, scope }, clientId: 'original' } as unknown as StoredSession)

test('login, reuse, uplift with changed client ID, exact grant check and refresh persistence', async () => {
  let value: string | null = null
  const vault = {
    async get() { return value }, async set(opt: { value: string }) { value = opt.value }, async delete() { value = null; return true },
  }
  const login = plan('alice.example', undefined, [], vault)
  expect(login.authorize).toBeTrue()
  await login.sessions.set(did, session('atproto'))
  const saved = await active(vault)
  expect(plan(did, saved).authorize).toBeFalse()
  expect(() => plan('did:web:other.example', saved)).toThrow('Account changed')
  const uplift = plan(did, saved, [create], vault)
  expect(uplift.authorize).toBeTrue()
  const id = (scope: string[]) => buildPublicClientMetadata({ redirect_uris: ['http://127.0.0.1/callback'], scope }).client_id
  expect(id(uplift.scope)).not.toBe(id(login.scope))
  await expect(uplift.sessions.set(did, session('atproto'))).rejects.toThrow('grant')
  await expect(uplift.sessions.set(did, session(`atproto ${create} transition:generic`))).rejects.toThrow('grant')
  await expect(uplift.sessions.set('did:web:other.example', saved)).rejects.toThrow('mismatch')
  expect(await active(vault)).toEqual(saved)
  await uplift.sessions.set(did, session(`atproto ${create}`))
  const reuse = plan(did, await active(vault), [create], vault)
  expect(reuse.authorize).toBeFalse()
  expect(reuse.sessions.get(did)?.clientId).toBe('original')
  const rotated = session(`atproto ${create}`)
  rotated.tokenSet.expires_at = 123
  await reuse.sessions.set(did, rotated)
  expect(await active(vault)).toEqual(rotated)
  expect(plan(did, rotated, ['blob?accept=image/png']).scope).toEqual([create, 'blob?accept=image/png'])
})

test('CLI and tools share record, proxy, GET and JSON POST operations', () => {
  const cli = (...args: string[]) => {
    const { tool, args: input } = command(args)
    return operation(tool, input, did, true)
  }
  const call = cli('create', collection, '{"text":"hello"}')
  expect(call.permissions).toEqual([create])
  expect(JSON.parse(String(call.init.body))).toEqual({ repo: did, collection, record: { $type: collection, text: 'hello' } })
  const method = 'app.bsky.actor.getProfiles'
  const get = cli('query', method, '{"actors":["alice.test","bob.test"]}', '--proxy', service)
  expect(get.url).toBe(`/xrpc/${method}?actors=alice.test&actors=bob.test`)
  expect(new Headers(get.init.headers).get('atproto-proxy')).toBe(service)
  expect(get.permissions).toEqual([`rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=${method}`])
  expect(cli('procedure', 'app.example.blog.add', '{"n":1}').init.body).toBe('{"n":1}')
  expect(cli('query', 'com.atproto.repo.listRecords', JSON.stringify({ collection })).url).toContain(encodeURIComponent(did))
  expect(cli('query', 'app.bsky.feed.getAuthorFeed', '--proxy', service).permissions).toHaveLength(1)
  expect(operation('list_records', { collection }, did).url).toContain(encodeURIComponent(did))
  expect(operation('get_record', { collection, repo: 'bob.test', rkey: 'self' }, did).url).toContain('repo=bob.test')
  expect(operation('put_record', { collection, record: {}, rkey: 'self' }, did).permissions).toEqual([create.replace('create', 'update')])
})

test('batch grants all permissions, rejects deletes, repo overrides and malformed writes', () => {
  const write = { $type: 'com.atproto.repo.applyWrites#create', collection, value: {} }
  const update = { ...write, $type: 'com.atproto.repo.applyWrites#update', rkey: 'self' }
  const batch = (...writes: unknown[]) => operation('apply_writes', { writes }, did)
  expect(batch(write, update, write).permissions).toEqual([create, create.replace('create', 'update')])
  expect(() => batch(write, { ...update, $type: 'com.atproto.repo.applyWrites#delete' })).toThrow()
  expect(() => batch({ ...write, repo: 'bob.test' })).toThrow()
  expect(() => operation('create_record', { collection, repo: 'bob.test', record: {} }, did)).toThrow()
  expect(() => operation('delete_record', {}, did)).toThrow()
  expect(tools).toHaveLength(8)
})

test('RPC needs a concrete service and cannot bypass dedicated tools or fetch credentials', () => {
  for (const nsid of ['com.atproto.repo.deleteRecord', 'com.atproto.repo.applyWrites', 'com.atproto.server.getServiceAuth',
    'tools.ozone.team.listMembers', 'chat.bsky.convo.sendMessage', 'com.atproto.identity.updateHandle', 'app.example.admin.run',
    'app.example.space.get', 'app.example.group.add', 'app.example.api.issueToken', 'com.atproto.temp.checkSignupQueue']) {
    for (const tool of ['xrpc_query', 'xrpc_procedure']) expect(() => operation(tool, { nsid, service }, did)).toThrow()
  }
  for (const target of [undefined, '*', 'did:web:api.bsky.app', service + '#extra', 'did:web:test.example#atproto_pds']) {
    expect(() => operation('xrpc_query', { nsid: 'app.bsky.actor.getProfile', service: target }, did)).toThrow()
  }
  expect(operation('xrpc_query', { nsid: 'com.atproto.identity.resolveHandle', service }, did).permissions).toEqual([])
})

test('blob byte limit, MIME scopes and bounded redacted responses', async () => {
  const blob = (mimeType: string, data = 'AA==') => operation('upload_blob', { mimeType, data }, did)
  expect(blob('image/png').permissions).toEqual(['blob?accept=image/png'])
  expect(() => blob('image/*')).toThrow()
  expect(() => blob('image/png', Buffer.alloc(5242881).toString('base64'))).toThrow()
  expect(await result(Response.json({ nested: [{ accessJwt: 'x', password: 'x', token: 'x', ok: true }] }))).toEqual({ nested: [{ ok: true }] })
  await expect(result(new Response('x'.repeat(1048577)))).rejects.toThrow('1 MiB')
  await expect(result(new Response('sensitive', { status: 403 }))).rejects.toThrow('HTTP 403')
})

test('stdio speaks MCP, pins DID, returns structured and text output, suppresses unexpected errors', async () => {
  const proc = Bun.spawn(['bun', '-e', `import {serve} from './atp'; await serve('${did}', async (did, name) => {
    if (name !== 'list_records') throw Error('sensitive'); return {did}
  })`], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' })
  const send = (id: number, method: string, params = {}) => proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
  send(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } })
  send(2, 'tools/list')
  send(3, 'tools/call', { name: 'list_records', arguments: { collection } })
  send(4, 'tools/call', { name: 'put_record' })
  proc.stdin.end()
  const lines = (await new Response(proc.stdout).text()).trim().split('\n').map(line => JSON.parse(line))
  expect(await proc.exited).toBe(0)
  const response = (id: number) => lines.find(line => line.id === id)?.result
  expect(response(2).tools).toHaveLength(8)
  expect(response(3).structuredContent).toEqual({ did })
  expect(JSON.parse(response(3).content[0].text)).toEqual({ did })
  expect(response(4).isError).toBeTrue()
  expect(JSON.stringify(lines)).not.toContain('sensitive')
})
