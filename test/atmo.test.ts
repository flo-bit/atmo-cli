import { expect, test } from 'bun:test'
import { buildPublicClientMetadata, type StoredSession } from '@atcute/oauth-node-client'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { command, encode, flags } from '../atmo'
import { execute, lock, login, plan } from '../auth'
import { result, type Env } from '../core'
import { publicRead } from '../helpers'
import { canon, compare, covers, fold } from '../scopes'
import { prepare, tools } from '../tools'
import { alice, bob, world } from './world'

const did = 'did:plc:z72i7hdynmk6r22z27h6tvur'
const collection = 'app.bsky.feed.post'
const service = 'did:web:api.bsky.app#bsky_appview'
const create = `repo?collection=${collection}&action=create`
const session = (scope: string, sub = did) => ({ tokenSet: { sub, scope }, clientId: 'original' } as unknown as StoredSession)
const env = (direct = false, destructive = false): Env => ({ ctx: { ...world().ctx, destructive }, direct, signal: AbortSignal.timeout(5000), me: async () => did })
const scopes = async (tool: string, args: unknown, direct = false) => (await prepare(tool, args, env(direct))).scopes

test('one keychain item: exact grant check, compare-and-swap against stale processes, refresh persistence', async () => {
  const w = world()
  const { vault } = w.ctx
  const name = `session:${did}`
  const raw = () => w.items.get(name) ?? null
  const first = plan(vault, name, did, null, ['atproto'])
  await first.set(name, session('atproto'))
  const saved = raw()
  const uplift = plan(vault, name, did, saved, ['atproto', create])
  const id = (scope: string[]) => buildPublicClientMetadata({ redirect_uris: ['http://127.0.0.1/callback'], scope }).client_id
  expect(id([create])).not.toBe(id([]))
  await expect(uplift.set(name, session('atproto'))).rejects.toThrow('grant')
  await expect(uplift.set(name, session(`atproto ${create} transition:generic`))).rejects.toThrow('grant')
  await expect(uplift.set(name, session('atproto', 'did:web:other.example'))).rejects.toThrow('mismatch')
  await expect(uplift.set('session:did:web:other.example', session(`atproto ${create}`))).rejects.toThrow('mismatch')
  expect(raw()).toBe(saved)
  // A server may respell a scope, not change what it means.
  await uplift.set(name, session(`atproto repo:${collection}?action=create`))
  // A narrowed grant is refused for a person, accepted where the server is known to narrow.
  await expect(plan(vault, name, did, raw(), ['atproto', create, 'blob:image/png']).set(name, session(`atproto ${create}`))).rejects.toThrow('grant')
  await plan(vault, name, did, raw(), ['atproto', create, 'blob:image/png'], { narrowing: true }).set(name, session(`atproto ${create}`))
  await expect(first.delete(name)).rejects.toThrow('Session changed')
  await expect(first.set(name, session('atproto'))).rejects.toThrow('Session changed')
  await expect(first.get(name)).rejects.toThrow('Session changed')
  const reuse = plan(vault, name, did, raw(), ['atproto', create])
  expect((await reuse.get(name))?.clientId).toBe('original') // loopback client ID kept for refresh
  const rotated = session(`atproto ${create}`)
  rotated.tokenSet.expires_at = 123
  await reuse.set(name, rotated)
  expect(JSON.parse(raw()!)).toEqual(rotated)
  await expect(uplift.clear()).rejects.toThrow('Session changed')
  await reuse.clear()
  expect(raw()).toBeNull()
})

test('scopes compare by meaning, the way a PDS reads them', () => {
  expect(canon('repo:a.b.c?action=create')).toBe(canon('repo?collection=a.b.c&action=create'))
  expect(covers(['repo:*'], 'repo:a.b.c?action=create')).toBeTrue()
  expect(covers(['repo:a.b.c?action=create'], 'repo:a.b.c?action=update')).toBeFalse()
  expect(covers(['repo:a.b.c?action=create', 'repo:a.b.c?action=update'], 'repo:a.b.c?action=create&action=update')).toBeTrue()
  expect(covers(['rpc:a.b.c?aud=*'], `rpc:a.b.c?aud=${encodeURIComponent(service)}`)).toBeTrue()
  expect(covers([`rpc:a.b.c?aud=${encodeURIComponent(service)}`], 'rpc:a.b.d?aud=did:web:api.bsky.app%23bsky_appview')).toBeFalse()
  expect(covers(['blob:image/*'], 'blob:image/png')).toBeTrue()
  expect(covers(['space:a.b.c?action=read'], `space:a.b.c?authority=${did}&skey=self&action=read_self`, did)).toBeTrue()
  expect(covers(['space:a.b.c?action=read'], 'space:a.b.c?authority=did:plc:other&action=read_self', did)).toBeFalse()
  expect(covers(['space:a.b.c?authority=*&action=read_self'], 'space:a.b.c?authority=did:plc:other&action=read', did)).toBeFalse()
  expect(covers(['space:a.b.c?collection=a.b.d&action=create'], 'space:a.b.c?collection=a.b.e&action=create', did)).toBeFalse()
  expect(covers(['space:a.b.c?action=read_self'], 'space:a.b.c?action=read_self&manage=update', did)).toBeFalse()
  // Reads ignore collections: a grant a server expanded with a type's declared collections still reads.
  expect(covers([`space:a.b.c?authority=${did}&collection=a.b.d&collection=a.b.e&action=read`], 'space:a.b.c?action=read', did)).toBeTrue()
  expect(covers(['space:a.b.c?action=read'], 'space:a.b.c?collection=a.b.d&action=read', did)).toBeTrue()
  // No `action` means all four, on both sides.
  expect(covers(['space:a.b.c?manage=update&action=read_self'], 'space:a.b.c?manage=update', did)).toBeFalse()
  expect(covers(['space:a.b.c?manage=update&action=read_self'], 'space:a.b.c?manage=update&action=read_self', did)).toBeTrue()
  // A write needs a named collection: a scope without one writes nothing.
  expect(covers(['space:a.b.c'], 'space:a.b.c?collection=a.b.d&action=create', did)).toBeFalse()
  expect(covers(['include:org.atgrp.authParticipate'], 'rpc:org.atgrp.requestJoin?aud=did:web:groups.test%23atgrp')).toBeTrue()
  expect(covers(['include:org.atgrp.authParticipate'], 'rpc:org.atgrp.internal.createGroup?aud=did:web:groups.test%23atgrp')).toBeFalse()
})

test('a grant may be respelled, regrouped or expanded by the server, never widened', () => {
  const read = 'space:a.b.c?skey=self&action=read_self'
  const write = 'space:a.b.c?skey=self&collection=a.b.d&action=create'
  // The reference server: `self` becomes the DID, declared collections are filled in, scopes are regrouped.
  expect(compare([read], [`space:a.b.c?authority=${did}&skey=self&collection=a.b.d&collection=a.b.e&action=read_self`], did)).toBe('same')
  expect(compare([read, write], [`space:a.b.c?authority=${did}&skey=self&collection=a.b.d&action=read_self&action=create`], did)).toBe('same')
  expect(compare(['repo:a.b.c?action=create', 'repo:a.b.c?action=update'], ['repo:a.b.c?action=create&action=update'])).toBe('same')
  expect(compare(['space:a.b.c?skey=self'], [`space:a.b.c?authority=${did}&skey=self&collection=a.b.d`], did)).toBe('same') // bare grant, declared collections
  expect(compare([read], [`space:a.b.c?authority=${did}&skey=self&collection=a.b.d&action=read_self&action=create`], did)).toBe('widened')
  expect(compare([read], [`space:a.b.c?authority=did:plc:other&skey=self&action=read_self`], did)).toBe('widened')
  expect(compare([read], [`space:a.b.c?authority=${did}&action=read_self`], did)).toBe('widened') // any key
  expect(compare([write], [`space:a.b.c?authority=${did}&skey=self&collection=a.b.e&action=create`], did)).toBe('widened')
  expect(compare(['repo:a.b.c?action=create'], ['repo:a.b.c?action=create', 'transition:generic'])).toBe('widened')
  expect(compare(['repo:a.b.c?action=create'], ['repo:a.b.c'])).toBe('widened')
  expect(compare([read, write], [`space:a.b.c?authority=${did}&skey=self&action=read_self`], did)).toBe('narrowed')
  // A known permission set may come back expanded. An unknown one too, but never into account-level access.
  expect(compare(['include:org.atgrp.authParticipate'], ['rpc:org.atgrp.requestJoin?aud=*', 'space:org.atgrp.meta?authority=*&skey=self&action=read'], did)).toBe('same') // nothing outside the set
  expect(compare(['include:org.atgrp.authParticipate'], ['rpc:org.atgrp.internal.createGroup?aud=*'], did)).toBe('widened')
  // An unknown permission set cannot be checked, so nothing a server expands it into is accepted.
  expect(compare(['include:app.example.authBasic'], ['include:app.example.authBasic'])).toBe('same')
  expect(compare(['include:app.example.authBasic'], ['repo:app.example.note?action=create'])).toBe('widened')
  expect(compare(['include:app.example.authBasic'], ['repo:*', 'rpc:*?aud=*'])).toBe('widened')
  expect(compare(['include:app.example.authBasic'], ['transition:generic'])).toBe('widened')
  expect(compare(['include:app.example.authBasic'], ['account:email'])).toBe('widened')
})

test('grants for one space fold into one scope only when that grants nothing extra', () => {
  expect(fold([`space:a.b.c?authority=${did}&skey=self&action=read_self`, 'space:a.b.c?skey=self&collection=a.b.d&action=create', 'repo:a.b.c'], did))
    .toEqual(['space?spaceType=a.b.c&skey=self&collection=a.b.d&action=read_self&action=create', 'repo:a.b.c'])
  expect(fold(['space:a.b.c?skey=self&collection=a.b.d&action=create', 'space:a.b.c?skey=self&collection=a.b.d&action=update'], did))
    .toEqual(['space?spaceType=a.b.c&skey=self&collection=a.b.d&action=create&action=update'])
  // create A + update B would also grant update A and create B: refused.
  expect(fold(['space:a.b.c?skey=self&collection=a.b.d&action=create', 'space:a.b.c?skey=self&collection=a.b.e&action=update'], did)).toBeUndefined()
  // Different keys or authorities are different spaces and stay apart.
  expect(fold(['space:a.b.c?skey=one&collection=a.b.d&action=create', 'space:a.b.c?skey=two&collection=a.b.e&action=update'], did)).toHaveLength(2)
})

test('CLI and tools share record, proxy, GET and JSON POST operations', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  const cli = async (...args: string[]) => { const { tool, args: input } = await command(args); return execute(w.ctx, tool, input, { direct: true }) }
  expect(await scopes('create_record', { collection, record: {} })).toEqual([create])
  await cli('create', collection, '{"text":"hello"}')
  expect(w.seen.at(-1)!.body).toEqual({ repo: alice, collection, record: { $type: collection, text: 'hello' } })
  const method = 'app.bsky.actor.getProfiles'
  expect(await scopes('xrpc_query', { nsid: method, service })).toEqual([`rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=${method}`])
  expect(await cli('query', method, '{"actors":["alice.test","bob.test"]}', '--proxy', service)).toEqual({ redacted: true, result: { proxied: service, accessJwt: '[redacted]', tokenCount: 3 } })
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds.test', as: alice, method })
  expect(await scopes('xrpc_procedure', { nsid: 'app.example.blog.add', input: { n: 1 } }, true)).toEqual([])
  await expect(scopes('xrpc_procedure', { nsid: 'app.example.blog.add', input: { n: 1 } })).rejects.toThrow('Invalid arguments')
  await expect(scopes('xrpc_query', { nsid: 'app.example.blog.get' })).rejects.toThrow('Explicit service')
  await cli('query', 'com.atproto.repo.listRecords', JSON.stringify({ collection }))
  expect(w.seen.at(-1)).toMatchObject({ as: alice, query: { repo: alice, collection } })
  // put_record is a single update, not an upsert, and needs only the update grant.
  expect(await scopes('put_record', { collection, record: {}, rkey: 'self' })).toEqual([create.replace('create', 'update')])
  const put = await execute(w.ctx, 'put_record', { collection, record: { text: 'x' }, rkey: 'rk1' })
  expect(w.seen.at(-1)).toMatchObject({ method: 'com.atproto.repo.applyWrites', body: { repo: alice, writes: [{ $type: 'com.atproto.repo.applyWrites#update', collection, rkey: 'rk1', value: { $type: collection, text: 'x' } }] } })
  expect(put).toEqual({ uri: `at://${alice}/${collection}/rk1`, cid: 'bafyfake', commit: { rev: 'r1' } })
})

test('batch grants all permissions, rejects deletes, repo overrides and malformed writes', async () => {
  const write = { $type: 'com.atproto.repo.applyWrites#create', collection, value: {} }
  const update = { ...write, $type: 'com.atproto.repo.applyWrites#update', rkey: 'self' }
  const batch = (...writes: unknown[]) => scopes('apply_writes', { writes })
  expect(await batch(write, update, write)).toEqual([create, create.replace('create', 'update'), create])
  await expect(batch(write, { ...update, $type: 'com.atproto.repo.applyWrites#delete' })).rejects.toThrow('Deletes are disabled')
  await expect(batch({ ...write, repo: 'bob.test' })).rejects.toThrow()
  await expect(scopes('create_record', { collection, repo: 'bob.test', record: {} })).rejects.toThrow()
  await expect(scopes('delete_record', {})).rejects.toThrow('Unknown tool')
  const names = tools(true).map(t => t.name)
  expect(names).toEqual(expect.arrayContaining(['get_record', 'list_records', 'create_record', 'put_record', 'apply_writes', 'upload_blob', 'xrpc_query', 'xrpc_procedure']))
  expect(names.filter(n => /delete|clear/.test(n))).toEqual([])
  expect(tools().some(t => t.annotations.destructiveHint)).toBeFalse()
  expect(tools(true).filter(t => t.annotations.destructiveHint).map(t => t.name).sort()).toEqual(['group_leave', 'group_remove_member', 'group_revoke_invite', 'group_set_roles', 'space_remove_members', 'space_update'])
})

test('RPC needs a concrete service and cannot bypass dedicated tools or fetch credentials', async () => {
  for (const nsid of ['com.atproto.repo.deleteRecord', 'com.atproto.repo.applyWrites', 'com.atproto.server.getServiceAuth',
    'tools.ozone.team.listMembers', 'chat.bsky.convo.sendMessage', 'com.atproto.identity.updateHandle', 'app.example.admin.run',
    'app.example.space.get', 'app.example.group.add', 'app.example.api.issueToken', 'com.atproto.temp.checkSignupQueue',
    'com.atproto.space.deleteRecord', 'com.atproto.space.deleteSpace', 'com.atproto.memberspace.removeMembers', 'org.atgrp.leaveGroup', 'org.atgrp.internal.deleteGroup']) {
    for (const tool of ['xrpc_query', 'xrpc_procedure']) for (const direct of [false, true]) {
      await expect(prepare(tool, { nsid, service }, env(direct, true))).rejects.toThrow('blocked')
    }
  }
  for (const target of [undefined, '*', 'did:web:api.bsky.app', service + '#extra', 'did:web:test.example#atproto_pds']) {
    await expect(scopes('xrpc_query', { nsid: 'app.bsky.actor.getProfile', service: target })).rejects.toThrow()
  }
  expect(await scopes('xrpc_query', { nsid: 'com.atproto.identity.resolveHandle', service })).toEqual(['rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=com.atproto.identity.resolveHandle'])
  expect(await scopes('xrpc_query', { nsid: 'com.atproto.identity.resolveHandle' })).toBeUndefined() // answered locally, no account
})

test('blob byte limit, MIME scopes and bounded redacted responses', async () => {
  expect(await scopes('upload_blob', { mimeType: 'image/png', data: 'AA==' })).toEqual(['blob:image/png'])
  await expect(scopes('upload_blob', { mimeType: 'image/*', data: 'AA==' })).rejects.toThrow()
  await expect(scopes('upload_blob', { mimeType: 'image/png', data: Buffer.alloc(5242881).toString('base64') })).rejects.toThrow()
  const data = { nested: [{ accessJwt: 'x', password: 'x', token: 'x', sessionToken: 'x', cookieRecipe: 1, tokenCount: 2 }], nextPageToken: 'next' }
  expect(await result(Response.json(data))).toEqual(data)
  expect(await result(Response.json(data))).toEqual(data)
  expect(await result(Response.json(data), true)).toEqual({ redacted: true, result: {
    nested: [{ accessJwt: '[redacted]', password: '[redacted]', token: '[redacted]', sessionToken: '[redacted]', cookieRecipe: 1, tokenCount: 2 }], nextPageToken: 'next',
  } })
  await expect(result(new Response('x'.repeat(1048577)))).rejects.toThrow('1 MiB')
  await expect(result(new Response('sensitive', { status: 403 }), true)).rejects.toThrow('HTTP 403')
  // A server's protocol error name is kept, its message never.
  const failed = result(Response.json({ error: 'ScopeMissingError', message: 'sensitive detail' }, { status: 403 }), true)
  await expect(failed).rejects.toThrow('HTTP 403 ScopeMissingError.')
  await expect(failed).rejects.not.toThrow('sensitive')
})

test('a concurrent process cannot start another refresh and closing releases the lock', () => {
  const dir = mkdtempSync(`${tmpdir()}/atmo-test-`)
  const path = `${dir}/lock`
  try {
    const db = lock(path)
    const peer = () => Bun.spawnSync(['bun', '-e', `import {lock} from './auth'; lock(${JSON.stringify(path)})`], { timeout: 20_000 })
    try { expect(peer().stderr.toString()).toContain('Another atmo operation') }
    finally { db.close() }
    expect(peer().exitCode).toBe(0)
  } finally { rmSync(dir, { recursive: true }) }
})

test('public repository reads resolve a verified handle and never use the OAuth handler', async () => {
  const signal = AbortSignal.timeout(1000)
  const other = 'did:web:bob.test'
  const actors = (pds = 'https://pds.test') => ({
    async resolve() { return { did: other, handle: 'bob.test', pds } },
    didDocumentResolver: { async resolve() { return { id: other } } },
    handleResolver: { async resolve() { return other } },
  }) as unknown as Parameters<typeof publicRead>[2]
  const call = (name: string, publicRepo = 'bob.test') => ({ name, publicRepo, localLookup: false, url: `/xrpc/com.atproto.repo.x?collection=${collection}&repo=${publicRepo}` })
  for (const name of ['get_record', 'list_records']) {
    const get = (async (url: URL, init: RequestInit) => {
      expect(url.origin).toBe('https://pds.test')
      expect(url.searchParams.get('repo')).toBe(other)
      expect(init).toEqual({ signal, redirect: 'error', credentials: 'omit' })
      return Response.json({ tokenCount: 1 })
    }) as unknown as typeof fetch
    expect(await publicRead(call(name), signal, actors(), get)).toEqual({ tokenCount: 1 })
  }
  await expect(publicRead(call('get_record', 'mallory.test'), signal, actors())).rejects.toThrow('Unverified handle')
  // A DID document cannot steer a read at a private, loopback or plain-HTTP host.
  const never = (() => { throw new Error('fetched') }) as unknown as typeof fetch
  for (const pds of ['http://pds.test', 'https://127.0.0.1', 'https://localhost', 'https://10.0.0.8', 'https://[::1]', 'https://intranet', 'https://pds.test:8443', 'https://u:p@pds.test']) {
    await expect(publicRead(call('get_record'), signal, actors(pds), never)).rejects.toThrow('Invalid public PDS')
  }
  const lookup = (method: string, params: Record<string, string>) => publicRead({
    name: 'xrpc_query', localLookup: true, url: `/xrpc/com.atproto.identity.resolve${method}?${new URLSearchParams(params)}`,
  }, signal, actors())
  expect(await lookup('Handle', { handle: 'bob.test' })).toEqual({ did: other })
  expect(await lookup('Did', { did: other })).toEqual({ didDoc: { id: other } })
  expect(await lookup('Identity', { identifier: other })).toEqual({ did: other, handle: 'bob.test', didDoc: { id: other } })
})

test('reading another account goes to its own server without credentials', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  w.records.set(`${bob}/${collection}/one`, { text: 'public' })
  const from = w.seen.length
  expect(await execute(w.ctx, 'get_record', { collection, rkey: 'one', repo: 'bob.test' })).toMatchObject({ value: { text: 'public' } })
  expect(w.seen.slice(from)).toEqual([expect.objectContaining({ origin: 'https://pds2.test', as: undefined, auth: undefined, query: { collection, rkey: 'one', repo: bob } })])
  expect(await execute(w.ctx, 'xrpc_query', { nsid: 'com.atproto.identity.resolveHandle', params: { handle: 'bob.test' } })).toEqual({ did: bob })
})

test('cancelled calls stop before the lock, the keychain or the network', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  const before = w.seen.length
  const touched = { ...w.ctx, vault: new Proxy(w.ctx.vault, { get() { throw new Error('keychain touched') } }) }
  await expect(execute(touched, 'create_record', { collection, record: {} }, { signal: AbortSignal.abort(new Error('stop')) })).rejects.toThrow('stop')
  // Cancelled after approval is needed: no browser is opened, nothing is written.
  const abort = new AbortController()
  w.browse = async () => { abort.abort(new Error('user cancelled')) }
  await expect(execute(w.ctx, 'create_record', { collection, record: {} }, { signal: abort.signal })).rejects.toThrow('user cancelled')
  expect(w.seen.length).toBe(before)
  expect(w.scope(`session:${alice}`)).toEqual(['atproto'])
})

test('a refresh is never interrupted by a cancelled request', async () => {
  const w = world()
  await login(w.ctx, 'alice.test', [create])
  const abort = new AbortController()
  await execute(w.ctx, 'create_record', { collection, record: {} }, { signal: abort.signal })
  abort.abort()
  // The token rotation ran under its own time limit, not the request's signal.
  expect(w.state.restoreSignal).toBeDefined()
  expect(w.state.restoreSignal!.aborted).toBeFalse()
})

const mcp = (body: string) => Bun.spawn(['bun', '-e', `import {serve} from './atmo'; await serve({ ${body} })`], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' })

test('cancelled MCP writes stop and never run queued calls later', async () => {
  const proc = mcp(`run: async (name, args, signal) => {
    if (name === 'create_record') {
      console.error('waiting')
      await new Promise(resolve => signal.addEventListener('abort', resolve))
      signal.throwIfAborted()
    }
    if (name !== 'list_records') console.error('unexpected write')
    return {ok:true}
  }`)
  const send = (msg: object) => proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...msg }) + '\n')
  const call = (id: number, name: string) => send({ id, method: 'tools/call', params: { name } })
  const cancel = (requestId: number) => send({ method: 'notifications/cancelled', params: { requestId } })
  const err = proc.stderr.getReader()
  try {
    call(1, 'create_record'); call(2, 'put_record'); await proc.stdin.flush()
    expect(new TextDecoder().decode((await err.read()).value)).toContain('waiting')
    cancel(2); cancel(1); call(3, 'list_records'); await proc.stdin.flush()
    const response = await proc.stdout.getReader().read()
    expect(JSON.parse(new TextDecoder().decode(response.value)).id).toBe(3)
    proc.stdin.end()
    expect((await err.read()).done).toBeTrue()
  } finally { proc.kill() }
}, 30_000)

test('stdio speaks MCP: tool list without destructive tools, structured and text output, binary as base64, errors suppressed', async () => {
  const proc = mcp(`run: async (name) => {
    if (name === 'get_blob') return { cid: 'c', size: 2, bytes: new Uint8Array([1, 2]) }
    if (name !== 'list_records') throw Error('sensitive'); return {did:'${did}'}
  }`)
  const send = (id: number, method: string, params = {}) => proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
  send(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } })
  send(2, 'tools/list')
  send(3, 'tools/call', { name: 'list_records', arguments: { collection } })
  send(4, 'tools/call', { name: 'put_record' })
  send(5, 'tools/call', { name: 'get_blob' })
  await proc.stdin.flush()
  const reader = proc.stdout.getReader()
  let output = ''
  while (output.split('\n').length < 6) {
    const chunk = await reader.read()
    if (chunk.done) break
    output += new TextDecoder().decode(chunk.value)
  }
  proc.stdin.end()
  const lines = output.trim().split('\n').map(line => JSON.parse(line))
  expect(await proc.exited).toBe(0)
  const response = (id: number) => lines.find(line => line.id === id)?.result
  const listed = response(2).tools as { name: string; description: string; annotations: { readOnlyHint: boolean } }[]
  expect(listed.map(t => t.name)).toEqual(tools().map(t => t.name))
  expect(listed.every(t => t.description.length > 20)).toBeTrue()
  expect(listed.find(t => t.name === 'list_records')!.annotations.readOnlyHint).toBeTrue()
  expect(listed.some(t => /leave|remove|delete/.test(t.name))).toBeFalse()
  expect(response(3).structuredContent).toEqual({ did })
  expect(JSON.parse(response(3).content[0].text)).toEqual({ did })
  expect(response(4).isError).toBeTrue()
  expect(response(5).structuredContent).toEqual({ cid: 'c', size: 2, data: 'AQI=' })
  expect(JSON.stringify(lines)).not.toContain('sensitive')
}, 30_000)

test('CLI flags and binary output', () => {
  const argv = ['--as', 'alice.test', 'login', '--scope', 'repo:a.b.c', '--for', 'create_record', '{}', '--scope', 'blob:image/png', '--destructive']
  expect(flags(argv, { as: 1, scope: 1, for: 2, destructive: 0 })).toEqual({ as: [['alice.test']], scope: [['repo:a.b.c'], ['blob:image/png']], for: [['create_record', '{}']], destructive: [[]] })
  expect(argv).toEqual(['login'])
  expect(() => flags(['--as'], { as: 1 })).toThrow('Usage')
  expect(encode({ cid: 'c', bytes: new Uint8Array([255]) })).toEqual({ cid: 'c', data: '/w==' })
})


test('identity and lexicon lookups never contact a private or loopback address named by a DID or handle', async () => {
  const { context } = await import('../auth')
  const asked: string[] = []
  const ctx = context({ vault: world().ctx.vault, fetch: (async (input: string | URL | Request) => { asked.push(String(input instanceof Request ? input.url : input)); return Response.json({}) }) as typeof fetch })
  const signal = AbortSignal.timeout(2000)
  for (const id of ['did:web:localhost', 'did:web:127.0.0.1', 'did:web:10.0.0.8', 'did:web:intranet', 'did:web:example.com%3A8443']) {
    await expect(ctx.actors.didDocumentResolver.resolve(id as never, { signal })).rejects.toThrow()
  }
  expect(asked).toEqual([])
})
