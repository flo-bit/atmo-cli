// Regressions from independent review: routing and identity fail closed.
import { expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { accounts, execute, identity, lock, login, logout, needs, permissions, use, withSession } from '../auth'
import { createAtmo, describe } from '../sdk'
import { methodPolicy } from '../tools'
import { alice, bob, group, host, world, type World } from './world'

const post = 'app.example.post'
const forum = `at:space/${group}/app.example.forum/self`
const signedIn = async (w: World, scopes: string[] = []) => { await login(w.ctx, 'alice.test', scopes); return w }
const sdk = (w: World, options: Parameters<typeof createAtmo>[0] = {}) => createAtmo(options, w.ctx)
const writes = (w: World) => w.seen.filter(s => s.verb === 'POST')
const secret = [{ text: 'private' }]

test('createMany: a malformed space or group target is an error, never a public write', async () => {
  const w = await signedIn(world(), ['repo:*'])
  const atmo = sdk(w)
  const bad: Record<string, unknown>[] = [
    { space: '' }, { space: null }, { space: 0 }, { space: false }, { space: 'at://did:plc:x/app.example.forum/self' }, { space: forum + '/' }, { space: [forum] },
    { space: forum, asGroup: '' }, { asGroup: '' }, { asGroup: null }, { asGroup: 'not a handle' }, { group }, { space: forum, group }, { Space: forum },
  ]
  for (const target of bad) {
    await expect(atmo.createMany({ collection: post, ...target } as never, secret)).rejects.toThrow()
  }
  await expect(atmo.createMany({ collection: '' }, secret)).rejects.toThrow('Invalid collection')
  await expect(atmo.createMany({ collection: post }, secret, { batch: 0 })).rejects.toThrow('batch')
  expect(writes(w)).toEqual([])
  expect(w.records.size).toBe(0)
  // Only an omitted (or undefined) space means the public repository.
  expect(await atmo.createMany({ collection: post, space: undefined }, [{ text: 'public' }])).toMatchObject({ written: 1 })
  // The same holds for the tools themselves: a present but empty target is invalid input.
  for (const args of [{ space: '' }, { space: forum, asGroup: '' }, { space: forum, group }]) {
    await expect(execute(w.ctx, 'space_create_record', { collection: post, record: secret[0], ...args })).rejects.toThrow('Invalid arguments')
  }
  await expect(execute(w.ctx, 'create_record', { collection: post, record: secret[0], asGroup: '' })).rejects.toThrow('Invalid arguments')
  await expect(execute(w.ctx, 'create_record', { collection: post, record: secret[0], group })).rejects.toThrow('Invalid arguments: input: unexpected field')
  expect(JSON.stringify([...w.records])).not.toContain('private')
})

test('createMany counts acknowledged batches, with or without results, and marks a failed batch uncertain', async () => {
  const w = await signedIn(world(), ['repo:*'])
  const atmo = sdk(w)
  w.state.fail = 'results' // 2xx with no `results`, as the lexicon allows
  expect(await atmo.createMany({ collection: post }, Array.from({ length: 5 }, (_, i) => ({ n: i })), { batch: 2 })).toEqual({ written: 5, results: [] })
  expect(w.records.size).toBe(5)
  let calls = 0
  w.state.hook = method => { if (method === 'com.atproto.repo.applyWrites' && ++calls === 2) w.state.fail = method }
  w.state.fail = undefined
  const failed = await atmo.createMany({ collection: post }, Array.from({ length: 5 }, (_, i) => ({ n: i })), { batch: 2 }).catch((e: unknown) => e) as { written: number; uncertain: number; message: string }
  expect([failed.written, failed.uncertain]).toEqual([2, 2])
  expect(failed.message).toContain('2 of 5 records written, the next 2 uncertain')
})

test('an ordinary account is never a group: not through a tool, the SDK, or a pin', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  await login(w.ctx, 'bob.test')
  const consents = w.state.consents.length
  const pinned = { ...w.ctx, pinned: [alice] as never }
  for (const ctx of [w.ctx, pinned]) {
    for (const name of ['bob.test', bob, 'pds2.test', alice]) {
      await expect(execute(ctx, 'create_record', { collection: post, record: {}, asGroup: name }, { as: alice })).rejects.toThrow()
      await expect(execute(ctx, 'space_create_record', { space: forum, collection: post, record: {}, asGroup: name }, { as: alice })).rejects.toThrow()
      await expect(execute(ctx, 'group_admit', { asGroup: name, member: bob }, { as: alice })).rejects.toThrow()
      // The session path checks again, whatever the caller planned.
      await expect(withSession(ctx, { as: alice, scopes: [], group: name }, async s => s.did)).rejects.toThrow()
    }
  }
  expect(describe(await execute(w.ctx, 'create_record', { collection: post, record: {}, asGroup: bob }, { as: alice }).catch((e: unknown) => e))).toContain('not-a-group-host')
  expect(w.state.consents.length).toBe(consents)
  expect(writes(w)).toEqual([])
  expect([...w.items.keys()].some(k => k.startsWith('group:'))).toBeFalse()
  // A group handle that does not point back at the group is refused.
  w.handles['fake.groups.test'] = group
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {}, asGroup: 'fake.groups.test' }, { as: alice })).rejects.toThrow('Unverified group handle')
  await expect(execute(w.ctx, 'group_get', { group: 'fake.groups.test' }, { as: alice })).rejects.toThrow('Unverified group handle')
  // group_resolve does not report an ordinary account as a group.
  await expect(execute(w.ctx, 'group_resolve', { group: 'bob.test' })).rejects.toThrow()
})

test('a group session needs a signed-in member, and the host must name that member', async () => {
  const w = world()
  // No signed-in actor: a group cannot be approved "by" an account that is not here.
  await expect(execute({ ...w.ctx, pinned: [alice] as never }, 'create_record', { collection: post, record: {}, asGroup: group })).rejects.toThrow('Run atmo login')
  await expect(withSession(w.ctx, { as: alice, scopes: [], group }, async s => s.did)).rejects.toThrow('Run atmo login')
  expect(w.state.consents).toEqual([])
  await login(w.ctx, 'alice.test')
  // Someone else approved at the host (another browser profile): the session is not kept or used.
  w.state.member = bob
  await expect(execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group })).rejects.toThrow('not bound to this member')
  // Refused before it was ever stored.
  expect(w.items.has(`group:${alice}:${group}`)).toBeFalse()
  expect(writes(w)).toEqual([])
  // A host that names no member at all is refused too.
  w.state.member = ''
  await expect(execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group })).rejects.toThrow('not bound to this member')
  w.state.member = undefined
  expect(await execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group })).toMatchObject({ uri: expect.stringContaining(`at://${group}/${post}/`) })
  expect(w.seen.at(-1)).toMatchObject({ origin: host, as: group })
})

test('pinning needs a signed-in account; a server or script cannot start as a signed-out DID', async () => {
  const w = world()
  await expect(identity(w.ctx, alice)).rejects.toThrow('Run atmo login')
  await expect(identity(w.ctx)).rejects.toThrow('Run atmo login')
  await login(w.ctx, 'alice.test')
  expect(await identity(w.ctx, 'alice.test')).toBe(alice)
  await expect(identity(w.ctx, bob)).rejects.toThrow('Run atmo login')
  await expect(identity({ ...w.ctx, pinned: [bob] as never }, alice)).rejects.toThrow('pinned to another account')
})

test('the SDK resolves its identity once: a changed default or a moved handle cannot redirect later batches', async () => {
  const w = world()
  await login(w.ctx, 'bob.test', ['repo:*'])
  await login(w.ctx, 'alice.test', ['repo:*'])
  // Unpinned script: the default at first use is kept.
  const atmo = sdk(w)
  let batches = 0
  w.state.hook = method => { if (method === 'com.atproto.repo.applyWrites' && ++batches === 1) w.state.switch = true }
  const records = Array.from({ length: 4 }, (_, i) => ({ n: i }))
  const run = atmo.createMany({ collection: post }, records, { batch: 2 })
  // Someone runs `atmo use bob` between the batches.
  const original = w.ctx.vault.get
  let switched = false
  w.ctx.vault.get = async o => {
    if (w.state.switch && !switched && o.name === 'accounts') { switched = true; const index = JSON.parse((await original(o))!); index.active = bob; w.items.set('accounts', JSON.stringify(index)) }
    return original(o)
  }
  await run
  expect(switched).toBeTrue()
  expect(w.seen.filter(s => s.method === 'com.atproto.repo.applyWrites').map(s => s.as)).toEqual([alice, alice])
  expect(await atmo.did()).toBe(alice)
  // Pinned by handle: the handle is verified once. When it later points at another account, calls still go to the first.
  const named = sdk(w, { as: 'alice.test' })
  await named.tool.create_record({ collection: post, record: {} })
  w.handles['alice.test'] = bob
  await named.tool.create_record({ collection: post, record: {} })
  expect(w.seen.slice(-2).map(s => s.as)).toEqual([alice, alice])
  // A fresh selection by that handle is verified now: it names whoever holds it today, never the
  // account remembered under that name.
  await execute(w.ctx, 'create_record', { collection: post, record: {} }, { as: 'alice.test' })
  expect(w.seen.at(-1)!.as).toBe(bob)
  // A handle that resolves to an account which does not claim it selects nobody.
  w.handles['stale.test'] = bob
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} }, { as: 'stale.test' })).rejects.toThrow('Unverified handle')
  await expect(use(w.ctx, 'stale.test')).rejects.toThrow('Unverified handle')
  // Runtime options cannot override the pin.
  await (atmo.call as (...a: unknown[]) => Promise<unknown>)('create_record', { collection: post, record: {} }, { as: bob, direct: false, interactive: true })
  expect(w.seen.at(-1)!.as).toBe(alice)
  await (atmo.tool.create_record as (...a: unknown[]) => Promise<unknown>)({ collection: post, record: {} }, { as: bob })
  expect(w.seen.at(-1)!.as).toBe(alice)
})

test('the keychain lock and the OAuth client are held until the request has settled', async () => {
  const dir = mkdtempSync(`${tmpdir()}/atmo-test-`)
  try {
    const w = world()
    const ctx = { ...w.ctx, lockPath: `${dir}/lock` }
    await login(ctx, 'alice.test', ['repo:*'])
    let release!: () => void
    w.state.gate = new Promise<void>(r => { release = r })
    let reached = false
    w.state.hook = () => { reached = true }
    const pending = execute(ctx, 'create_record', { collection: post, record: {} })
    while (!reached) await Bun.sleep(1)
    // The request is in flight: another process cannot start a refresh or a login.
    expect(() => lock(`${dir}/lock`)).toThrow('Another atmo operation')
    await expect(accounts(ctx)).rejects.toThrow('Another atmo operation')
    w.state.gate = undefined
    release()
    // The mock throws if the OAuth client was disposed before the request used it.
    expect(await pending).toMatchObject({ cid: 'bafyfake' })
    lock(`${dir}/lock`).close()
    // The same through the SDK's typed client and withSession.
    w.state.gate = new Promise<void>(r => { release = r })
    reached = false
    const held = withSession(ctx, { as: alice, scopes: [] }, s => s.handle('/xrpc/com.atproto.repo.listRecords?collection=a.b.c&repo=' + alice))
    while (!reached) await Bun.sleep(1)
    expect(() => lock(`${dir}/lock`)).toThrow('Another atmo operation')
    w.state.gate = undefined
    release()
    expect((await held).ok).toBeTrue()
  } finally { rmSync(dir, { recursive: true }) }
})

test('a token rotated in the middle of a call is stored even when the call is cancelled', async () => {
  const w = await signedIn(world(), ['repo:*'])
  const before = w.items.get(`session:${alice}`)
  const abort = new AbortController()
  w.state.expire = true
  w.state.hook = () => abort.abort(new Error('cancelled'))
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} }, { signal: abort.signal })).rejects.toThrow('cancelled')
  expect(w.state.refreshes).toHaveLength(1)
  expect(w.items.get(`session:${alice}`)).not.toBe(before)
})

test('cancelling stops group host calls before they are sent: no code spent, no group created', async () => {
  const w = await signedIn(world())
  const args = { host: 'groups.test', handle: 'riders.groups.test', displayName: 'Riders', metaPublicRead: false, joinPolicy: 'approval' as const }
  await execute(w.ctx, 'group_can_create', { host: 'groups.test' })
  await login(w.ctx, 'alice.test', (await needs(w.ctx, 'group_create', args, alice)).scopes)
  // Cancelled after the service auth token is minted and before the founder POST leaves.
  const abort = new AbortController()
  w.state.hook = method => { if (method === 'com.atproto.server.getServiceAuth') abort.abort(new Error('cancelled')) }
  const from = w.seen.length
  await expect(execute(w.ctx, 'group_create', args, { signal: abort.signal })).rejects.toThrow()
  expect(w.methods(from)).not.toContain('org.atgrp.internal.createGroup')
  // Already cancelled: neither the host check nor anything else is sent.
  const sent = w.seen.length
  await expect(execute(w.ctx, 'group_get', { group }, { signal: AbortSignal.abort(new Error('early')) })).rejects.toThrow('early')
  expect(w.seen.length).toBe(sent)
})

test('deletes are refused on every path; control records and access removal are gated', async () => {
  const w = await signedIn(world(), ['repo:*'])
  for (const method of ['app.example.data.deleteRecord', 'app.example.feed.removePost', 'app.example.x.clearAll', 'app.example.x.purge', 'com.example.revokeAccess', 'app.example.x.applyWrites',
    'com.atproto.repo.deleteRecord', 'com.atproto.space.deleteSpace', 'com.atproto.space.clearRecords', 'com.atproto.server.getServiceAuth', 'com.atproto.server.createAppPassword']) {
    expect(methodPolicy(method)).toBe('never')
  }
  expect(['com.atproto.repo.createRecord', 'com.atproto.space.updateSpace', 'com.atproto.memberspace.putMembers', 'org.atgrp.requestJoin'].map(methodPolicy)).toEqual(['tools', 'tools', 'tools', 'tools'])
  expect(methodPolicy('app.bsky.feed.getTimeline')).toBe('ok')
  const before = w.seen.length
  for (const destructive of [false, true]) {
    const ctx = { ...w.ctx, destructive }
    const atmo = sdk(w, { destructive })
    for (const nsid of ['app.example.data.deleteRecord', 'app.example.feed.removePost', 'com.atproto.repo.deleteRecord', 'com.atproto.space.deleteRecord']) {
      await expect(execute(ctx, 'xrpc_procedure', { nsid, service: 'did:web:app.example#svc', input: {} }, { direct: true })).rejects.toThrow('blocked')
      await expect(execute(ctx, 'xrpc_procedure', { nsid, input: {} }, { direct: true })).rejects.toThrow('blocked')
      await expect(atmo.client().post(nsid as never, { input: {} } as never)).rejects.toThrow('Method blocked')
      await expect(atmo.client({ proxy: 'did:web:app.example#svc' }).post(nsid as never, { input: {} } as never)).rejects.toThrow('Method blocked')
    }
    // The typed client cannot reach repository, space or group methods either, so it cannot bypass their checks.
    for (const nsid of ['com.atproto.repo.applyWrites', 'com.atproto.repo.createRecord', 'com.atproto.space.applyWrites', 'com.atproto.space.updateSpace', 'com.atproto.memberspace.removeMembers', 'org.atgrp.leaveGroup']) {
      await expect(atmo.client().post(nsid as never, { input: {} } as never)).rejects.toThrow('Method blocked')
    }
    expect(() => atmo.client({ proxy: 'did:web:pds.test#atproto_pds' as never })).toThrow('Invalid proxy')
    // Membership, roles and policies are not ordinary records.
    const members = `at:space/${group}/org.atgrp.members/self`
    for (const collection of ['org.atgrp.membership', 'org.atgrp.role', 'org.atgrp.config', 'com.atproto.space.policy', 'com.atproto.memberspace.member']) {
      await expect(execute(ctx, 'space_put_record', { space: members, collection, rkey: bob, record: { roles: [] }, asGroup: group })).rejects.toThrow('control records')
      await expect(execute(ctx, 'space_create_record', { space: members, collection, record: {} })).rejects.toThrow('control records')
      await expect(execute(ctx, 'space_apply_writes', { space: members, writes: [{ $type: 'com.atproto.space.applyWrites#update', collection, rkey: 'x', value: {} }] })).rejects.toThrow('control records')
      await expect(execute(ctx, 'apply_writes', { writes: [{ $type: 'com.atproto.repo.applyWrites#create', collection: post, value: {} }, { $type: 'com.atproto.repo.applyWrites#update', collection, rkey: 'x', value: {} }] })).rejects.toThrow('control records')
    }
  }
  expect(w.seen.length).toBe(before)
})

test('taking access away from a space member needs destructive tools; adding and raising does not', async () => {
  const w = await signedIn(world())
  const notes = `at:space/${alice}/app.example.notes/self`
  await execute(w.ctx, 'space_create', { spaceType: 'app.example.notes', skey: 'self', policy: { $type: 'com.atproto.memberspace.policy' } })
  const put = (ctx: typeof w.ctx, read: boolean, write: boolean) => execute(ctx, 'space_put_members', { space: notes, members: [{ did: bob, read, write }] })
  await put(w.ctx, true, true)
  await expect(put(w.ctx, true, false)).rejects.toThrow('takes access away')
  await expect(put(w.ctx, false, false)).rejects.toThrow('takes access away')
  expect(w.spaces.get(notes)!.get('members')).toEqual([{ did: bob, read: true, write: true }])
  await put({ ...w.ctx, destructive: true }, true, false)
  expect((w.spaces.get(notes)!.get('members') as unknown[]).at(-1)).toEqual({ did: bob, read: true, write: false })
})

test('a failed private update never points at a public tool; the old ambiguous group argument is gone', async () => {
  const w = await signedIn(world())
  const failed = await execute(w.ctx, 'space_put_record', { space: forum, collection: post, rkey: 'missing', record: {} }).catch((e: Error) => e.message)
  expect(failed).toBe('XRPC failed: HTTP 400 RecordNotFound. space_put_record only replaces an existing record.')
  expect(failed).not.toContain('create_record')
  // `group` used to mean "act as" on space tools and "look at" on group tools. Acting is now always `asGroup`.
  await expect(execute(w.ctx, 'space_create_record', { space: forum, collection: post, record: {}, group })).rejects.toThrow('Invalid arguments')
  await expect(execute(w.ctx, 'group_admit', { group, member: bob })).rejects.toThrow('Invalid arguments')
  await expect(execute(w.ctx, 'group_get', { asGroup: group })).rejects.toThrow('Invalid arguments')
  expect(writes(w).filter(s => !s.method.startsWith('com.atproto.space.'))).toEqual([])
  expect(writes(w).every(s => s.as === alice)).toBeTrue()
})

test('group grants: a withheld scope is not asked again after folding, and a fold never widens', async () => {
  const w = await signedIn(world())
  w.granting = (did, asked) => did === group ? asked.map(s => s.replace('&action=create', '')) .filter(s => s.includes('action=')) : asked
  const read = () => execute(w.ctx, 'space_list_records', { space: forum, asGroup: group })
  const write = () => execute(w.ctx, 'space_create_record', { space: forum, collection: post, record: {}, asGroup: group }).catch((e: unknown) => describe(e))
  await read()
  expect(await write()).toContain('HTTP 403')
  const consents = w.state.consents.length
  // The folded scope differs textually from what is missing. It is still recognised as already asked.
  expect(await write()).toContain('HTTP 403')
  await read()
  expect(w.state.consents.length).toBe(consents)
  // create on one collection plus update on another cannot be one scope: only this call's permissions are asked.
  const both = world()
  await login(both.ctx, 'alice.test')
  await execute(both.ctx, 'space_create_record', { space: forum, collection: post, record: {}, asGroup: group })
  await execute(both.ctx, 'space_put_record', { space: forum, collection: 'app.example.reply', rkey: 'r', record: {}, asGroup: group }).catch(() => {})
  expect(both.state.consents.at(-1)!.scope).toEqual(['space?spaceType=app.example.forum&skey=self&collection=app.example.reply&action=update'])
  // A group host that grants more than was asked is refused like any server.
  const greedy = world()
  await login(greedy.ctx, 'alice.test')
  greedy.granting = (did, asked) => did === group ? [...asked, 'repo:*'] : asked
  await expect(execute(greedy.ctx, 'space_list_records', { space: forum, asGroup: group })).rejects.toThrow('Unexpected permission grant')
  expect(greedy.items.has(`group:${alice}:${group}`)).toBeFalse()
})

test('the CLI rejects flags a command does not take instead of dropping them', () => {
  const run = (...args: string[]) => {
    const p = Bun.spawnSync(['bun', 'atmo.ts', ...args], { timeout: 20_000, env: { ...process.env, ATMO_AS: '', ATP_AS: '' } })
    return p.stderr.toString().trim()
  }
  // `--group` on a call used to be stripped, and the call ran as the person.
  expect(run('call', 'space_create_record', '{}', '--group', 'riders.groups.example')).toContain('call does not take --group')
  expect(run('call', 'tid', '--forget')).toContain('call does not take --forget')
  expect(run('create', 'app.example.note', '{}', '--out', 'x')).toContain('create does not take --out')
  expect(run('accounts', '--destructive')).toContain('accounts does not take --destructive')
  expect(run('call', 'tid', '--bogus')).toContain('call does not take --bogus')
  expect(run('call', 'nope')).toBe('Unknown tool. Run atmo tools.')
})

test('a grant is checked before it is stored: cancelling right after a wrong approval leaves nothing to reuse', async () => {
  const w = await signedIn(world())
  const name = `group:${alice}:${group}`
  const approve = async (url: string) => { const u = new URL(url); await fetch(`${u.searchParams.get('redirect')}?state=${u.searchParams.get('state')}&code=ok`).catch(() => {}) }
  w.state.member = bob // Bob's browser profile approved at the host
  const abort = new AbortController()
  w.browse = async url => { await approve(url); abort.abort(new Error('cancelled')) }
  await expect(execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group }, { signal: abort.signal })).rejects.toThrow()
  await w.state.browsing
  expect(w.items.has(name)).toBeFalse()
  // The next call as Alice must ask again; it cannot write as the group on Bob's approval.
  const consents = w.state.consents.length
  w.state.member = undefined
  w.browse = approve
  await execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group })
  expect(w.state.consents.length).toBe(consents + 1)
  expect(JSON.parse(w.items.get(name)!).atp).toEqual({ member: alice, host })
  // A stored group session without that mark, or marked for someone else, is removed, not used.
  for (const atp of [undefined, { member: bob, host }, { member: alice, host: 'https://other.test' }, { person: true }]) {
    await execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group })
    const tampered = { ...JSON.parse(w.items.get(name)!), atp }
    w.items.set(name, JSON.stringify(tampered))
    const sent = writes(w).length
    await expect(execute(w.ctx, 'create_record', { collection: post, record: { text: 'y' }, asGroup: group })).rejects.toThrow('was not verified for this member')
    expect(w.items.has(name)).toBeFalse()
    expect(writes(w).length).toBe(sent)
  }
})

test('a group is never signed in as a person', async () => {
  const w = world()
  // Signing in "as" the group would put a group-issued grant under session:<group>, and later calls without asGroup would write as it.
  await expect(login(w.ctx, 'riders.groups.test')).rejects.toThrow('This account is a group')
  await expect(login(w.ctx, group)).rejects.toThrow('This account is a group')
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} }, { as: group, interactive: true })).rejects.toThrow('This account is a group')
  expect([...w.items.keys()].some(k => k.startsWith('session:'))).toBeFalse()
  expect(w.state.consents).toEqual([])
  expect(writes(w)).toEqual([])
  // Past the host check, a token response that names a member is still refused for a person slot, before it is stored.
  await login(w.ctx, 'alice.test')
  const kept = w.items.get(`session:${alice}`)
  w.state.member = alice
  w.state.personMember = true
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} })).rejects.toThrow('This account is a group')
  expect(w.items.get(`session:${alice}`)).toBe(kept)
  expect(writes(w)).toEqual([])
})

test('an unknown permission set is refused up front, and whatever a server expands one into is never accepted', async () => {
  const w = await signedIn(world())
  await expect(login(w.ctx, 'alice.test', ['include:app.example.permissions'])).rejects.toThrow('Unknown permission set')
  expect(w.state.consents).toHaveLength(1)
  const kept = w.items.get(`session:${alice}`)!
  const { plan } = await import('../auth')
  const store = plan(w.ctx.vault, `session:${alice}`, alice, kept, ['atproto', 'include:app.example.permissions'])
  await expect(store.set(`session:${alice}`, { tokenSet: { sub: alice, scope: 'atproto repo:* rpc:*?aud=*' } } as never)).rejects.toThrow('Unexpected permission grant')
  expect(w.items.get(`session:${alice}`)).toBe(kept)
})

test('a handle given with --as is resolved once per operation', async () => {
  const w = world()
  await login(w.ctx, 'alice.test', ['repo:*'])
  await login(w.ctx, 'bob.test', ['repo:*'])
  // The handle changes hands right after the first lookup of a call.
  let lookups = 0
  const resolve = w.ctx.actors.resolve.bind(w.ctx.actors)
  w.ctx.actors.resolve = async (id, o) => {
    if (id !== 'alice.test') return resolve(id, o)
    const found = await resolve(id, o)
    if (lookups++ === 0) w.handles['alice.test'] = bob
    return found
  }
  // This tool asks who is acting while planning (for the space scope) and again to open the session.
  await execute(w.ctx, 'space_list', { spaceType: 'app.example.forum', authority: alice }, { as: 'alice.test', interactive: true })
  expect(lookups).toBe(1)
  // Planned for Alice and sent as Alice: scope, session and server all belong to one account.
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds.test', as: alice, method: 'com.atproto.space.listSpaces' })
  expect(w.scope(`session:${alice}`).at(-1)).toBe(`space?spaceType=app.example.forum&action=read_self&authority=${alice}`)
})

test('as a group: an unfiltered space list asks for the read grant the host gives; uploads need a paired write', async () => {
  const w = await signedIn(world())
  expect((await needs(w.ctx, 'space_list', { asGroup: group }, alice)).scopes).toEqual(['space?spaceType=*&action=read'])
  expect((await needs(w.ctx, 'space_list', { asGroup: group, spaceType: 'app.example.forum' }, alice)).scopes).toEqual(['space?spaceType=app.example.forum&authority=*&action=read_self'])
  expect((await needs(w.ctx, 'space_list', {}, alice)).scopes).toEqual(['space?spaceType=*&authority=*&action=read_self'])
  // The host expands the wildcard into `read` on each space the member's roles read. That is within what was asked.
  w.granting = (did, asked) => did === group ? asked.flatMap(s => s.includes('spaceType=*') ? [`space:app.example.forum?authority=${group}&skey=self&action=read`] : [s]) : asked
  await execute(w.ctx, 'space_list', { asGroup: group })
  expect(w.scope(`group:${alice}:${group}`)).toEqual(['atproto', `space:app.example.forum?authority=${group}&skey=self&action=read`])
  // A group host grants an upload only beside a write. Approving both together works in one consent.
  const both = await signedIn(world())
  both.granting = (did, asked) => did === group && !asked.some(s => /action=(create|update)/.test(s) || s.startsWith('repo')) ? asked.filter(s => !s.startsWith('blob')) : asked
  const atmo = sdk(both)
  await atmo.authorize([['upload_blob', { mimeType: 'image/png', data: 'AA==', asGroup: group }], ['create_record', { collection: post, record: {}, asGroup: group }]])
  expect(both.state.consents.at(-1)!.scope).toEqual(['blob:image/png', `repo?collection=${post}&action=create`])
  await atmo.tool.upload_blob({ mimeType: 'image/png', data: 'AA==', asGroup: group })
  expect(both.seen.at(-1)).toMatchObject({ origin: host, as: group, method: 'com.atproto.repo.uploadBlob' })
  expect(both.state.consents.filter(c => c.did === group)).toHaveLength(1)
})

// ---- third review round ----

const approve = async (url: string) => { const u = new URL(url); await fetch(`${u.searchParams.get('redirect')}?state=${u.searchParams.get('state')}&code=ok`).catch(() => {}) }
/** Runs `after` once, right after the keychain write of the first item whose name starts with `prefix`. */
function onStore(w: World, prefix: string, after: () => void) {
  const set = w.ctx.vault.set.bind(w.ctx.vault)
  let fired = false
  w.ctx.vault.set = async o => { await set(o); if (!fired && o.name.startsWith(prefix)) { fired = true; after() } }
}

test('a group session is in the index before its token is stored: cancel, crash or a failed save cannot hide it from logout', async () => {
  const name = `group:${alice}:${group}`
  const call = (w: World, signal?: AbortSignal) => execute(w.ctx, 'create_record', { collection: post, record: { text: 'x' }, asGroup: group }, { signal })
  const groups = (w: World) => JSON.parse(w.items.get('accounts')!).groups
  // The right member approves; the call is cancelled while the token is being written.
  const w = await signedIn(world())
  w.browse = approve
  const abort = new AbortController()
  onStore(w, 'group:', () => abort.abort(new Error('cancelled')))
  await expect(call(w, abort.signal)).rejects.toThrow()
  await w.state.browsing
  expect(w.items.has(name)).toBeTrue()
  expect(Object.keys(groups(w))).toEqual([name])
  expect((await accounts(w.ctx))[0]!.groups).toEqual([group])
  expect(Object.keys((await permissions(w.ctx, alice)).groups)).toEqual([group])
  expect(writes(w)).toEqual([])
  // Logout reaches it: revoked and gone, nothing left to reuse.
  await logout(w.ctx, alice, true)
  expect(w.state.revoked).toEqual([`session:${alice}`, name])
  expect([...w.items.keys()]).toEqual(['accounts'])
  await login(w.ctx, 'alice.test')
  const consents = w.state.consents.length
  await call(w)
  expect(w.state.consents.length).toBe(consents + 1)

  // The token write itself fails: nothing is stored, the entry holds no claim about what was asked, and the next call asks.
  const failing = await signedIn(world())
  failing.browse = approve
  const set = failing.ctx.vault.set.bind(failing.ctx.vault)
  let broken = true
  failing.ctx.vault.set = async o => { if (broken && o.name.startsWith('group:')) throw new Error('keychain locked'); await set(o) }
  await expect(call(failing, AbortSignal.timeout(2000))).rejects.toThrow()
  await failing.state.browsing
  expect(failing.items.has(name)).toBeFalse()
  expect(groups(failing)).toEqual({ [name]: { asked: [] } })
  broken = false
  const before = failing.state.consents.length
  await call(failing)
  expect(failing.state.consents.length).toBe(before + 1)
  expect(groups(failing)[name].asked).toEqual([`repo?collection=${post}&action=create`])

  // The index save after the token write fails: the session is still listed, so logout still revokes it.
  const late = await signedIn(world())
  late.browse = approve
  const save = late.ctx.vault.set.bind(late.ctx.vault)
  let stored = false
  late.ctx.vault.set = async o => { if (stored && o.name === 'accounts') throw new Error('keychain locked'); await save(o); if (o.name.startsWith('group:')) stored = true }
  await expect(call(late, AbortSignal.timeout(2000))).rejects.toThrow()
  await late.state.browsing
  stored = false
  expect(late.items.has(name)).toBeTrue()
  await logout(late.ctx, alice)
  expect(late.state.revoked).toContain(name)
  expect(late.items.has(name)).toBeFalse()
})

test('an approval for more that never completes is not mistaken for one the host withheld', async () => {
  const w = await signedIn(world())
  const name = `group:${alice}:${group}`
  w.browse = approve
  await execute(w.ctx, 'create_record', { collection: post, record: {}, asGroup: group })
  const asked = JSON.parse(w.items.get('accounts')!).groups[name].asked
  // Asking for an upload too: the browser is closed without approving.
  w.browse = async () => {}
  await expect(execute(w.ctx, 'upload_blob', { mimeType: 'image/png', data: 'AA==', asGroup: group }, { signal: AbortSignal.timeout(300) })).rejects.toThrow()
  expect(JSON.parse(w.items.get('accounts')!).groups[name].asked).toEqual(asked)
  // So the next call asks again instead of sending a request that must fail.
  w.browse = approve
  const consents = w.state.consents.length
  await execute(w.ctx, 'upload_blob', { mimeType: 'image/png', data: 'AA==', asGroup: group })
  expect(w.state.consents.length).toBe(consents + 1)
})

test('a personal session is in the index before its token is stored', async () => {
  // First sign-in through an interactive call (not `atmo login`), cancelled while the token is written.
  const w = world()
  w.browse = approve
  const abort = new AbortController()
  onStore(w, 'session:', () => abort.abort(new Error('cancelled')))
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} }, { as: alice, interactive: true, signal: abort.signal })).rejects.toThrow()
  await w.state.browsing
  expect(w.items.has(`session:${alice}`)).toBeTrue()
  expect((await accounts(w.ctx)).map(a => [a.did, a.signedIn])).toEqual([[alice, true]])
  expect(writes(w)).toEqual([])
  await logout(w.ctx, alice, true)
  expect(w.state.revoked).toEqual([`session:${alice}`])
  expect(await accounts(w.ctx)).toEqual([])
  // The same through `atmo login`, cancelled at the same point.
  const viaLogin = world()
  viaLogin.browse = approve
  const stop = new AbortController()
  onStore(viaLogin, 'session:', () => stop.abort(new Error('cancelled')))
  await expect(login(viaLogin.ctx, 'alice.test', [], stop.signal)).rejects.toThrow()
  await viaLogin.state.browsing
  expect((await accounts(viaLogin.ctx)).map(a => [a.did, a.signedIn])).toEqual([[alice, true]])
  // A legacy session is listed before it is moved, too.
  const legacy = world()
  legacy.items.set('oauth-session', JSON.stringify({ tokenSet: { sub: alice, scope: 'atproto', access_token: 'a' }, dpopKey: {}, authMethod: {} }))
  const set = legacy.ctx.vault.set.bind(legacy.ctx.vault)
  legacy.ctx.vault.set = async o => { if (o.name.startsWith('session:')) throw new Error('keychain locked'); await set(o) }
  await expect(accounts(legacy.ctx)).rejects.toThrow()
  expect(JSON.parse(legacy.items.get('accounts')!).accounts).toEqual([{ did: alice }])
  expect(legacy.items.has('oauth-session')).toBeTrue() // nothing lost: the move is retried next time
})

test('paginate goes on past an empty page that carries a cursor, and stops on a missing or repeated one', async () => {
  const w = await signedIn(world())
  const pages: Record<string, { records: unknown[]; cursor?: string }> = {
    '': { records: [{ n: 1 }], cursor: 'a' }, a: { records: [], cursor: 'b' }, b: { records: [{ n: 2 }], cursor: 'c' }, c: { records: [] },
  }
  const asked: string[] = []
  const fetchPds = w.ctx.fetch
  const atmo = sdk(w)
  // Serve canned pages for one collection through the session.
  w.state.pages = (cursor?: string) => { asked.push(cursor ?? ''); return pages[cursor ?? ''] }
  const got = []
  for await (const r of atmo.paginate('list_records', { collection: 'app.example.paged' })) got.push(r.n)
  expect(got).toEqual([1, 2])
  expect(asked).toEqual(['', 'a', 'b', 'c'])
  // A server that keeps answering the same cursor does not loop forever.
  pages.c = { records: [{ n: 3 }], cursor: 'a' }
  asked.length = 0
  const looped = []
  for await (const r of atmo.paginate('list_records', { collection: 'app.example.paged' })) looped.push(r.n)
  expect(looped).toEqual([1, 2, 3])
  expect(asked).toEqual(['', 'a', 'b', 'c'])
  void fetchPds
})

test('blob scopes use the positional form, so a type with + is asked for and matched correctly', async () => {
  const w = await signedIn(world())
  expect((await needs(w.ctx, 'upload_blob', { mimeType: 'image/svg+xml', data: 'AA==' }, alice)).scopes).toEqual(['blob:image/svg+xml'])
  // As a reference PDS parses a query string, `accept=image/svg+xml` would be "image/svg xml".
  expect(new URLSearchParams('accept=image/svg+xml').get('accept')).toBe('image/svg xml')
  const { covers, compare } = await import('../scopes')
  expect(covers(['blob:image/svg+xml'], 'blob:image/svg+xml')).toBeTrue()
  expect(covers(['blob:image/*'], 'blob:image/svg+xml')).toBeTrue()
  expect(covers(['blob?accept=image/svg%2Bxml'], 'blob:image/svg+xml')).toBeTrue()
  expect(covers(['blob:image/png'], 'blob:image/svg+xml')).toBeFalse()
  expect(compare(['atproto', 'blob:image/svg+xml'], ['atproto', 'blob:image/svg+xml'])).toBe('same')
  // End to end: asked, granted, stored and accepted by the server's own matcher.
  w.browse = approve
  await execute(w.ctx, 'upload_blob', { mimeType: 'image/svg+xml', data: 'AA==' })
  expect(w.scope(`session:${alice}`)).toEqual(['atproto', 'blob:image/svg+xml'])
  expect(w.seen.at(-1)).toMatchObject({ method: 'com.atproto.repo.uploadBlob', as: alice })
})

test('the method guard reads the words of a name, not only its first verb', () => {
  for (const method of ['app.example.bulkDelete', 'app.example.batchRemove', 'app.example.hardDeletePost', 'app.example.x.softDelete', 'app.example.adminPurgeAll', 'app.example.importRepo']) {
    expect(methodPolicy(method)).toBe('never')
  }
  for (const method of ['app.example.getDeletedPosts', 'app.example.listRemovals', 'app.example.clearance', 'app.example.getImportStatus', 'app.bsky.feed.getTimeline']) {
    expect(methodPolicy(method)).toBe('ok')
  }
})
