// Realistic flows against the offline world: accounts and consent, Spaces, Atmosphere Groups, helpers and the SDK.
import { expect, test } from 'bun:test'
import type { StoredSession } from '@atcute/oauth-node-client'
import { recordCid } from '@atmo-dev/groups/space'
import { accounts, execute, login, logout, permissions, use } from '../auth'
import { createAtmo, describe, TID } from '../sdk'
import { alice, bob, group, host, hostDid, world, type World } from './world'

const post = 'app.example.post'
const forum = `at:space/${group}/app.example.forum/self`
const notes = `at:space/${alice}/app.example.notes/self`
const signedIn = async (w: World, scopes: string[] = []) => { await login(w.ctx, 'alice.test', scopes); return w }
const sdk = (w: World, options: Parameters<typeof createAtmo>[0] = {}) => createAtmo(options, w.ctx)
const publicWrites = (w: World) => w.seen.filter(s => s.method.startsWith('com.atproto.repo.') && s.verb === 'POST')

// ---- accounts and consent ----

test('login asks for several narrow permissions at once, and the first operations need no second approval', async () => {
  const w = world()
  const atmo = sdk(w, { as: alice })
  const calls = [
    ['create_record', { collection: post, record: { text: 'hi' } }],
    ['space_create_record', { space: notes, collection: 'app.example.note', record: { text: 'private' } }],
    ['group_get', { group: 'riders.groups.test' }],
  ] as const
  const scopes = []
  for (const [tool, args] of calls) scopes.push(...(await atmo.scopes(tool, args as never)).scopes)
  expect(scopes).toEqual([
    `repo?collection=${post}&action=create`,
    'space?spaceType=app.example.notes&skey=self&collection=app.example.note&action=create',
    `rpc?aud=${hostDid}%23atgrp&lxm=org.atgrp.internal.getGroup`,
  ])
  expect(await atmo.login('alice.test', scopes)).toBe(alice)
  expect(w.state.consents).toEqual([{ did: alice, scope: scopes }])
  // The server writes the account's DID for the implied authority. That is the same grant, not a wider one.
  expect(w.scope(`session:${alice}`)).toEqual(['atproto', scopes[0]!, `${scopes[1]}&authority=${alice}`, scopes[2]!])
  for (const [tool, args] of calls) await atmo.call(tool, args as never)
  expect(w.state.consents).toHaveLength(1)
  expect(w.state.opens).toBe(1)
})

test('a missing permission is requested automatically, once, together with everything already granted', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  await atmo.tool.create_record({ collection: post, record: { text: 'one' } })
  await atmo.tool.create_record({ collection: post, record: { text: 'two' } })
  await atmo.tool.upload_blob({ mimeType: 'image/png', data: 'AA==' })
  expect(w.state.consents.map(c => c.scope)).toEqual([[], [`repo?collection=${post}&action=create`], [`repo?collection=${post}&action=create`, 'blob:image/png']])
  // A broader grant already covers a narrower need: no new consent.
  const broad = world()
  await login(broad.ctx, 'alice.test', ['repo:*', 'blob:image/*'])
  await sdk(broad).tool.create_record({ collection: post, record: {} })
  await sdk(broad).tool.upload_blob({ mimeType: 'image/png', data: 'AA==' })
  expect(broad.state.consents).toHaveLength(1)
})

test('several accounts, each in its own DID-keyed keychain item; --as, use and pinning choose explicitly', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  await login(w.ctx, 'bob.test')
  expect([...w.items.keys()].sort()).toEqual(['accounts', `session:${alice}`, `session:${bob}`])
  expect(await accounts(w.ctx)).toEqual([
    { did: alice, handle: 'alice.test', active: false, signedIn: true, groups: [] },
    expect.objectContaining({ did: bob, active: true, signedIn: true }),
  ])
  const write = (options = {}) => execute(w.ctx, 'create_record', { collection: post, record: {} }, options)
  await write()
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds2.test', as: bob, body: { repo: bob } })
  await write({ as: 'alice.test' })
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds.test', as: alice, body: { repo: alice } })
  expect(await use(w.ctx, 'alice.test')).toBe(alice)
  await write()
  expect(w.seen.at(-1)!.as).toBe(alice)
  // A pinned process ignores the default and refuses any other identity.
  const pinned = { ...w.ctx, pinned: [bob] as never }
  await execute(pinned, 'create_record', { collection: post, record: {} })
  expect(w.seen.at(-1)!.as).toBe(bob)
  await expect(execute(pinned, 'create_record', { collection: post, record: {} }, { as: alice })).rejects.toThrow('pinned to another account')
  await expect(login(pinned, 'alice.test')).rejects.toThrow()
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} }, { as: 'carol.test' })).rejects.toThrow()
  // A script's pinned identity survives someone running `atmo use` elsewhere.
  const script = sdk(w, { as: bob })
  await use(w.ctx, alice)
  await script.tool.create_record({ collection: post, record: {} })
  expect(w.seen.at(-1)!.as).toBe(bob)
  // Each account keeps its own grants.
  expect((await permissions(w.ctx, 'bob.test')).scope).toEqual(['atproto', `repo?collection=${post}&action=create`])
  expect((await permissions(w.ctx)).did).toBe(alice)
})

test('a session from the single-account version is kept and moved to a DID-keyed item', async () => {
  const w = world()
  const legacy = JSON.stringify({ tokenSet: { sub: alice, scope: 'atproto repo:app.example.post?action=create', access_token: 'a', refresh_token: 'r' }, dpopKey: {}, authMethod: {}, clientId: 'http://localhost?x' })
  w.items.set('oauth-session', legacy)
  await execute(w.ctx, 'create_record', { collection: post, record: {} })
  expect(w.state.consents).toEqual([])
  expect(w.items.get(`session:${alice}`)).toBe(legacy)
  expect(w.items.has('oauth-session')).toBeFalse()
  expect(await accounts(w.ctx)).toEqual([{ did: alice, active: true, signedIn: true, groups: [] }])
  // Never overwrites a newer DID-keyed session with the old one. The old one is revoked and removed,
  // so it cannot come back as a login later.
  const newer = world()
  await login(newer.ctx, 'alice.test')
  const current = newer.items.get(`session:${alice}`)
  newer.items.set('oauth-session', legacy)
  await accounts(newer.ctx)
  expect(newer.items.get(`session:${alice}`)).toBe(current)
  expect(newer.items.has('oauth-session')).toBeFalse()
  expect(newer.state.revoked).toEqual(['oauth-session'])
  // Logout, then reopening: nothing is resurrected, with or without forget.
  await logout(newer.ctx, alice)
  expect((await accounts(newer.ctx)).map(a => [a.did, a.signedIn, a.active])).toEqual([[alice, false, false]])
  await expect(execute(newer.ctx, 'create_record', { collection: post, record: {} })).rejects.toThrow('Run atmo login')
  // A legacy item that turns up after its account signed out (an old binary wrote it) is retired, not adopted.
  newer.items.set('oauth-session', legacy)
  expect((await accounts(newer.ctx)).map(a => a.signedIn)).toEqual([false])
  expect([...newer.items.keys()]).toEqual(['accounts'])
  await logout(newer.ctx, alice, true).catch(() => {})
  newer.items.set('oauth-session', 'not json')
  expect(await accounts(newer.ctx)).toEqual([])
  expect([...newer.items.keys()]).toEqual(['accounts'])
  await expect(logout(w.ctx, alice, true, 'riders.groups.test')).rejects.toThrow('cannot be combined')
  expect((await accounts(w.ctx)).map(a => a.did)).toEqual([alice])
})

test('logout revokes the account and its group sessions; others stay; forget drops it from the picker', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  await login(w.ctx, 'bob.test')
  await execute(w.ctx, 'group_admit', { asGroup: group, member: bob }, { as: alice })
  expect(w.items.has(`group:${alice}:${group}`)).toBeTrue()
  expect(await logout(w.ctx, 'alice.test')).toBe(alice)
  expect(w.state.revoked).toEqual([`session:${alice}`, `group:${alice}:${group}`])
  expect([...w.items.keys()].sort()).toEqual(['accounts', `session:${bob}`])
  expect((await accounts(w.ctx)).map(a => [a.handle, a.signedIn])).toEqual([['alice.test', false], ['bob.test', true]])
  await expect(execute(w.ctx, 'create_record', { collection: post, record: {} }, { as: alice })).rejects.toThrow('Run atmo login')
  await expect(use(w.ctx, alice)).rejects.toThrow('Run atmo login')
  await logout(w.ctx, 'alice.test', true)
  expect((await accounts(w.ctx)).map(a => a.handle)).toEqual(['bob.test'])
})

test('the account picker: remembered accounts with verified pictures, local filtering, handle or DID entry, locked-down page', async () => {
  const w = world()
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3])
  const avatar = await w.blob(png)
  const html5 = await w.blob(new TextEncoder().encode('<html><script>alert(1)</script>'))
  w.records.set(`${alice}/app.bsky.actor.profile/self`, { displayName: 'Alice <b>', avatar: { $type: 'blob', ref: { $link: avatar }, mimeType: 'image/png', size: 11 } })
  w.records.set(`${bob}/app.bsky.actor.profile/self`, { displayName: 'Bob', avatar: { $type: 'blob', ref: { $link: html5 }, mimeType: 'image/png', size: 31 } })
  await login(w.ctx, 'alice.test')
  await login(w.ctx, 'bob.test')
  expect((await accounts(w.ctx)).map(a => [a.handle, a.displayName, a.avatar])).toEqual([['alice.test', 'Alice <b>', avatar], ['bob.test', 'Bob', html5]])
  const probes: Record<string, unknown> = {}
  const from = w.seen.length
  w.browse = async url => {
    const u = new URL(url)
    if (u.origin === 'https://auth.test') return void await fetch(`${u.searchParams.get('redirect')}?state=${u.searchParams.get('state')}&code=ok`)
    const key = u.searchParams.get('k')!
    const api = (path: string, init: RequestInit = {}) => fetch(new URL(path, u), { ...init, headers: { 'x-atmo-key': key, ...init.headers } })
    const pick = (actor: string) => api('/pick', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ actor }) })
    const page = await fetch(u)
    const html = await page.text()
    probes.csp = page.headers.get('content-security-policy')
    probes.cache = page.headers.get('cache-control')
    // Remembered accounts are embedded as data, never as markup. No secret and no remote address reaches the page.
    probes.embedded = html.includes('"handle":"alice.test"') && html.includes('Alice \\u003cb>') && !html.includes('<b>')
    probes.remote = /https?:\/\//.test(html)
    probes.secrets = /access_token|refresh_token|at-\d|rt-\d/.test(html)
    // Filtering happens in the page: there is no search endpoint, and nothing typed is sent anywhere.
    probes.search = (await api('/search?q=ali')).status
    probes.network = w.seen.length - from
    const pic = await fetch(new URL(`/avatar/${key}/${encodeURIComponent(alice)}`, u))
    probes.picture = [pic.status, pic.headers.get('content-type'), [...new Uint8Array(await pic.arrayBuffer())].join() === [...png].join()]
    // A blob that is not a picture by its bytes is never served, whatever its record claims.
    probes.notPicture = (await fetch(new URL(`/avatar/${key}/${encodeURIComponent(bob)}`, u))).status
    probes.noKey = [(await fetch(new URL(`/avatar/wrong/${encodeURIComponent(alice)}`, u))).status, (await fetch(new URL('/', u))).status,
      (await fetch(new URL('/pick', u), { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"actor":"bob.test"}' })).status]
    probes.rebind = (await fetch(u, { headers: { host: 'evil.test' } })).status
    probes.forged = (await fetch(new URL('/callback?state=guess&code=x', u))).status
    probes.unknown = await (await pick('nobody.test')).json()
    // Two picks at once: one at a time, and only the last choice can finish.
    const [first, second] = await Promise.all([pick(alice), pick('@bob.test')].map(async r => new URL(((await (await r).json()) as { url: string }).url)))
    const finish = (auth: URL) => fetch(`${auth.searchParams.get('redirect')}?state=${auth.searchParams.get('state')}&code=ok`).then(async r => (await r.text()).includes('Signed in'), () => false)
    probes.superseded = await finish(first!)
    probes.finished = await finish(second!)
    probes.again = await finish(second!)
    probes.late = await pick(alice).then(r => r.status, () => 'closed')
  }
  await use(w.ctx, alice)
  expect(await login(w.ctx, undefined, ['repo:app.example.post?action=create'])).toBe(bob)
  await w.state.browsing
  expect(probes).toEqual({
    csp: expect.stringMatching(/^default-src 'none'; img-src 'self'; style-src 'nonce-.+'; script-src 'nonce-.+'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'$/),
    cache: 'no-store', embedded: true, remote: false, secrets: false, search: 404, network: 0,
    picture: [200, 'image/png', true], notPicture: 404,
    noKey: [404, 404, 404], rebind: 404, forged: 404, unknown: { error: 'Could not resolve handle or DID.' },
    superseded: false, finished: true, again: false, late: expect.anything(),
  })
  // The choice that finished is the default. The superseded one changed nothing afterwards.
  expect((await accounts(w.ctx)).find(a => a.active)!.did).toBe(bob)
  // Picking an account that is already signed in with nothing new to approve needs no consent.
  const before = w.state.consents.length
  w.browse = async url => {
    const u = new URL(url)
    await fetch(new URL('/pick', u), { method: 'POST', headers: { 'content-type': 'application/json', 'x-atmo-key': u.searchParams.get('k')! }, body: JSON.stringify({ actor: alice }) })
  }
  expect(await login(w.ctx)).toBe(alice)
  expect(w.state.consents.length).toBe(before)
})

test('a denied or mismatched approval stores nothing', async () => {
  const w = world()
  w.browse = async url => { const u = new URL(url); await fetch(`${u.searchParams.get('redirect')}?state=${u.searchParams.get('state')}&error=access_denied`) }
  await expect(login(w.ctx, 'alice.test')).rejects.toThrow()
  expect([...w.items.keys()]).toEqual([])
  // A server that grants more than was asked is refused, and the earlier session stays intact.
  const greedy = await signedIn(world())
  const kept = greedy.items.get(`session:${alice}`)
  greedy.granting = (_, asked) => [...asked, 'transition:generic']
  await expect(execute(greedy.ctx, 'create_record', { collection: post, record: {} })).rejects.toThrow('Unexpected permission grant')
  expect(greedy.items.get(`session:${alice}`)).toBe(kept)
  expect(publicWrites(greedy)).toEqual([])
})

// ---- Spaces ----

test('own space: create, list, inspect, members, records and blobs, each with an exact space scope', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  const policy = { $type: 'com.atproto.memberspace.policy', publishPolicy: true }
  expect(await atmo.tool.space_create({ spaceType: 'app.example.notes', skey: 'self', policy })).toEqual({ space: notes })
  expect(w.state.consents.at(-1)!.scope).toEqual(['space?spaceType=app.example.notes&skey=self&action=read_self&manage=create'])
  expect(await atmo.tool.space_list({ spaceType: 'app.example.notes' })).toEqual({ spaces: [{ space: notes }] })
  expect(await atmo.tool.space_get({ space: notes })).toEqual({ space: notes, policy })
  await atmo.tool.space_put_members({ space: notes, members: [{ did: bob, read: true, write: false }] })
  expect(await atmo.tool.space_members({ space: notes })).toEqual({ members: [{ did: bob, read: true, write: false }] })
  const made = await atmo.tool.space_create_record({ space: notes, collection: 'app.example.note', record: { text: 'private' }, rkey: 'n1' })
  expect(made.uri).toBe(`${notes}/${alice}/app.example.note/n1`)
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds.test', method: 'com.atproto.space.createRecord', as: alice, body: { space: notes, repo: alice, record: { $type: 'app.example.note', text: 'private' } } })
  await atmo.tool.space_put_record({ space: notes, collection: 'app.example.note', rkey: 'n1', record: { text: 'edited' } })
  expect(w.seen.at(-1)).toMatchObject({ method: 'com.atproto.space.applyWrites', body: { writes: [{ $type: 'com.atproto.space.applyWrites#update', rkey: 'n1' }] } })
  await expect(atmo.tool.space_put_record({ space: notes, collection: 'app.example.note', rkey: 'missing', record: {} })).rejects.toThrow('HTTP 400 RecordNotFound')
  expect((await atmo.tool.space_get_record({ space: notes, collection: 'app.example.note', rkey: 'n1' })).value).toEqual({ $type: 'app.example.note', text: 'edited' })
  expect((await atmo.tool.space_list_records({ space: notes })).records).toHaveLength(1)
  const blob = await atmo.tool.space_get_blob({ space: notes, cid: 'bafkreidogqfzz75tpkmjzjke425xqcrmpcib2p5tg44hnbirumdbpl5adu' })
  expect([...blob.bytes]).toEqual([0])
  await expect(atmo.tool.space_get_blob({ space: notes, cid: 'bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' })).rejects.toThrow()
  // Everything granted is for this one space type. Nothing public was asked for or written.
  const granted = w.scope(`session:${alice}`).slice(1)
  expect(granted.every(s => s.startsWith('space?spaceType=app.example.notes&'))).toBeTrue()
  expect(publicWrites(w)).toEqual([])
  expect(w.records.size).toBe(0)
})

test('a space write never falls back to the public repository', async () => {
  const w = await signedIn(world(), ['repo:*'])
  const atmo = sdk(w)
  w.state.fail = 'com.atproto.space.createRecord'
  await expect(atmo.tool.space_create_record({ space: notes, collection: post, record: { text: 'secret' } })).rejects.toThrow('HTTP 501')
  w.state.fail = 'com.atproto.space.applyWrites'
  await expect(atmo.createMany({ space: notes, collection: post }, [{ text: 'secret' }])).rejects.toThrow('Stopped: 0 of 1 records written, the next 1 uncertain')
  w.state.fail = undefined
  expect(publicWrites(w)).toEqual([])
  expect(JSON.stringify([...w.records])).not.toContain('secret')
  // A broad public grant does not stand in for a space grant either.
  expect(w.state.consents.at(-1)!.scope).toContain(`space?spaceType=app.example.notes&skey=self&collection=${post}&action=create`)
})

test('someone else\'s space: own records with read_self, other writers only with a read grant for that exact space', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  await atmo.tool.space_create_record({ space: forum, collection: post, record: { text: 'mine' } })
  expect(w.state.consents.at(-1)!.scope).toEqual([`space?spaceType=app.example.forum&authority=${group}&skey=self&collection=${post}&action=create`])
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds.test', as: alice, body: { space: forum, repo: alice } })
  await atmo.tool.space_list_records({ space: forum })
  expect(w.state.consents.at(-1)!.scope.at(-1)).toBe(`space?spaceType=app.example.forum&authority=${group}&skey=self&action=read_self`)
  expect((await atmo.scopes('space_list_records', { space: forum, repo: bob })).scopes).toEqual([`space?spaceType=app.example.forum&authority=${group}&skey=self&action=read`])
  expect((await atmo.scopes('space_get', { space: forum })).scopes).toEqual([`space?spaceType=app.example.forum&authority=${group}&skey=self&action=read`])
  await expect(atmo.tool.space_list_records({ space: forum, repo: bob, cursor: 'x' })).rejects.toThrow('No cursor')
  // An unfiltered listing says so in what it asks for.
  expect((await atmo.scopes('space_list', {})).scopes).toEqual(['space?spaceType=*&authority=*&action=read_self'])
})

// ---- Atmosphere Groups ----

test('discover and inspect a group: host, membership, roles, spaces and policies, members with pagination, records', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  expect(await atmo.tool.group_host({ host: 'groups.test' })).toEqual({ origin: host, did: hostDid })
  expect(w.state.consents).toHaveLength(1) // no account needed to check a host
  const view = await atmo.tool.group_get({ group: 'riders.groups.test' })
  expect(view).toMatchObject({ did: group, displayName: 'Riders', memberCount: 2, viewer: { member: true, roles: ['admin'], actions: ['admit'] },
    spaces: [{ uri: forum, type: 'app.example.forum', policy: { publicRead: false, grants: [{ role: 'member', read: true, write: true }] } }] })
  // The call went straight to the host with service auth for that one method at that one host.
  expect(w.state.consents.at(-1)!.scope).toEqual([`rpc?aud=${hostDid}%23atgrp&lxm=org.atgrp.internal.getGroup`])
  expect(w.seen.slice(-2)).toMatchObject([
    { origin: 'https://pds.test', method: 'com.atproto.server.getServiceAuth', as: alice, query: { aud: `${hostDid}#atgrp`, lxm: 'org.atgrp.internal.getGroup' } },
    { origin: host, method: 'org.atgrp.internal.getGroup', as: `service-auth:${alice}`, query: { group } },
  ])
  expect((await atmo.tool.group_list({ host: 'https://groups.test' })).groups).toMatchObject([{ did: group, handle: 'riders.groups.test' }])
  const members = []
  for await (const m of atmo.paginate('group_members', { group, limit: 1 })) members.push(m.did)
  expect(members).toEqual([alice, bob])
  const { records } = await atmo.tool.group_list_records({ group, space: forum, collection: post })
  expect(records).toEqual([expect.objectContaining({ repo: bob, rkey: 'p1', value: { $type: post, text: 'members only' } })])
  await expect(atmo.tool.group_list_records({ group, space: notes })).rejects.toThrow()
  // A server that is not a group host is never sent service auth.
  const before = w.seen.length
  await expect(atmo.tool.group_list({ host: 'pds.test' })).rejects.toThrow()
  await expect(atmo.tool.group_list({ host: 'http://127.0.0.1:2600' })).rejects.toThrow()
  expect(w.methods(before).filter(m => m !== 'com.atproto.server.describeServer')).toEqual([])
})

test('membership as a person: join writes the confirmation privately; leaving is destructive and off by default', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  expect(await atmo.tool.group_join({ group })).toMatchObject({ status: 'admitted', confirmed: true })
  expect(w.state.consents.at(-1)!.scope).toEqual([
    `rpc?aud=${hostDid}%23atgrp&lxm=org.atgrp.requestJoin`,
    `space?spaceType=org.atgrp.members&authority=${group}&skey=self&collection=org.atgrp.confirmation&action=create`,
  ])
  expect(w.spaces.get(`at:space/${group}/org.atgrp.members/self`)!.has(`${alice}/org.atgrp.confirmation/self`)).toBeTrue()
  expect(publicWrites(w)).toEqual([])
  await expect(atmo.tool.group_leave({ group })).rejects.toThrow('Destructive tools are disabled')
  expect(w.methods().includes('org.atgrp.leaveGroup')).toBeFalse()
  const bold = sdk(w, { destructive: true })
  expect(await bold.tool.group_leave({ group })).toEqual({ alreadyGone: false, confirmationDeleted: true })
  expect(w.spaces.get(`at:space/${group}/org.atgrp.members/self`)!.size).toBe(0)
  expect(await atmo.tool.group_can_create({ host: 'groups.test' })).toEqual({ canCreateGroup: true })
  expect(await atmo.tool.group_create({ host: 'groups.test', handle: 'riders.groups.test', displayName: 'Riders', metaPublicRead: false, joinPolicy: 'approval' }))
    .toEqual({ did: group, meta: `at:space/${group}/org.atgrp.meta/self`, members: `at:space/${group}/org.atgrp.members/self` })
})

test('acting as a group is explicit: a separate session at the group host, approved by the member, kept apart from theirs', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  // Without `group`, the same write goes to the member's own server as the member.
  await atmo.tool.space_create_record({ space: forum, collection: post, record: { text: 'as me' } })
  expect(w.seen.at(-1)).toMatchObject({ origin: 'https://pds.test', as: alice, body: { repo: alice } })
  await atmo.tool.space_create_record({ space: forum, collection: post, record: { text: 'as the group' }, asGroup: 'riders.groups.test' })
  expect(w.seen.at(-1)).toMatchObject({ origin: host, as: group, body: { space: forum, repo: group, record: { text: 'as the group' } } })
  // Consent was for the group's account, with a scope naming the group's own space.
  expect(w.state.consents.at(-1)).toEqual({ did: group, scope: [`space?spaceType=app.example.forum&skey=self&collection=${post}&action=create`] })
  expect(w.scope(`session:${alice}`).some(s => s.includes('authority=did:plc:group') === false && s.includes('app.example.forum'))).toBeFalse()
  expect(await accounts(w.ctx)).toMatchObject([{ did: alice, groups: [group] }])
  // More permissions for the same space fold into one scope for it, as the host's approval page needs.
  await atmo.tool.space_list_records({ space: forum, asGroup: group })
  expect(w.state.consents.at(-1)!.scope).toEqual([`space?spaceType=app.example.forum&skey=self&collection=${post}&action=create&action=read_self`])
  // A public record as the group goes to the group host, never to the member's repository.
  await atmo.tool.create_record({ collection: post, record: { text: 'announcement' }, asGroup: group })
  expect(w.seen.at(-1)).toMatchObject({ origin: host, as: group, method: 'com.atproto.repo.createRecord', body: { repo: group } })
  expect(w.records.has(`${alice}/${post}/rk1`)).toBeFalse()
  // Another member's approval is never reused.
  await login(w.ctx, 'bob.test')
  const consents = w.state.consents.length
  await execute(w.ctx, 'create_record', { collection: post, record: {}, asGroup: group }, { as: bob })
  expect(w.state.consents.length).toBe(consents + 1)
  expect([...w.items.keys()].filter(k => k.startsWith('group:')).sort()).toEqual([`group:${alice}:${group}`, `group:${bob}:${group}`])
})

test('a group host narrows a grant to the member\'s roles; that is reported, not retried in a loop', async () => {
  const w = await signedIn(world())
  w.granting = (did, asked) => did === group ? asked.filter(s => !s.includes('org.atgrp.membership')) : asked
  const atmo = sdk(w)
  const refused = () => atmo.tool.group_admit({ asGroup: group, member: bob }).then(() => 'ok', describe)
  expect(await refused()).toContain('Request reauthorize: no-permission (HTTP 403 ScopeMissing')
  const consents = w.state.consents.length
  expect(await refused()).toContain('its host may withhold what your roles do not allow')
  expect(w.state.consents.length).toBe(consents)
  expect(w.spaces.get(`at:space/${group}/org.atgrp.members/self`)).toBeUndefined()
  // After the member's roles change, dropping the group session lets the next call ask again.
  w.granting = (_, asked) => asked
  await logout(w.ctx, undefined, false, 'riders.groups.test')
  expect(w.items.has(`group:${alice}:${group}`)).toBeFalse()
  expect(w.items.has(`session:${alice}`)).toBeTrue()
  await atmo.tool.group_admit({ asGroup: group, member: bob }).catch(() => {})
  expect(w.state.consents.length).toBe(consents + 1)
  // The host checks roles again at every write, whatever the session holds.
  w.granting = (_, asked) => asked
  w.state.roles = ['member']
  await expect(atmo.tool.group_invite({ asGroup: group, person: bob })).rejects.toThrow()
  expect(describe(await atmo.tool.group_invite({ asGroup: group, person: bob }).catch((e: unknown) => e))).toBe('Request refused: no-permission (HTTP 403 Forbidden).')
})

test('managing as the group: admit and invite; removals are destructive', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w, { destructive: true })
  const members = `at:space/${group}/org.atgrp.members/self`
  w.spaces.set(members, new Map([[`${group}/org.atgrp.role/member`, { $type: 'org.atgrp.role', default: true, permissions: [], canAssign: [] }]]))
  expect(await atmo.tool.group_admit({ asGroup: group, member: bob })).toMatchObject({ did: bob, roles: ['member'] })
  expect(w.spaces.get(members)!.get(`${group}/org.atgrp.membership/${bob}`)).toMatchObject({ roles: ['member'] })
  const invite = await atmo.tool.group_invite({ asGroup: group, person: bob, message: 'Join us' })
  expect(invite.uri.startsWith(`at:space/${bob}/org.atgrp.inbox/self/${group}/org.atgrp.invite/`)).toBeTrue()
  expect(w.seen.at(-1)).toMatchObject({ origin: host, as: group })
  await atmo.tool.group_revoke_invite({ asGroup: group, invite: invite.uri })
  expect(w.spaces.get(`at:space/${bob}/org.atgrp.inbox/self`)!.size).toBe(0)
  await atmo.tool.group_remove_member({ asGroup: group, member: bob })
  expect(w.spaces.get(members)!.has(`${group}/org.atgrp.membership/${bob}`)).toBeFalse()
  for (const tool of ['group_remove_member', 'group_set_roles'] as const) {
    await expect(sdk(w).call(tool, { group, member: bob, roles: ['member'] } as never)).rejects.toThrow('Destructive tools are disabled')
  }
})

// ---- helpers and SDK ----

test('helpers need no account: identity, lexicons, validation, TIDs, CIDs, facets, verified blobs', async () => {
  const w = world()
  const atmo = sdk(w)
  expect(await atmo.tool.resolve_identity({ actor: 'alice.test' })).toMatchObject({ did: alice, handle: 'alice.test', pds: 'https://pds.test', didDoc: { id: alice } })
  expect((await atmo.tool.get_lexicon({ nsid: 'app.example.note' })).id).toBe('app.example.note')
  const check = (args: object) => atmo.tool.validate({ nsid: 'app.example.note', ...args } as never)
  expect(await check({ record: { text: 'hi', tag: { name: 'x' } } })).toEqual({ valid: true })
  expect(await check({ record: { text: 'too long' }, rkey: 'not-a-tid' })).toEqual({ valid: false, issues: [{ code: 'invalid_string_format', path: 'key' }, { code: 'invalid_string_length', path: 'object.text' }] })
  expect(await check({ record: { text: 'hi', tag: {} } })).toMatchObject({ valid: false }) // follows references to other lexicons
  const find = (args: object) => atmo.tool.validate({ nsid: 'app.example.find', ...args } as never)
  expect(await find({ params: { q: 'x', limit: 5 } })).toEqual({ valid: true })
  expect(await find({ params: { limit: 50 } })).toMatchObject({ valid: false })
  expect(await find({ output: { hits: ['a'] } })).toEqual({ valid: true })
  expect(await find({ output: { hits: [1] } })).toMatchObject({ valid: false })
  await expect(find({ input: {} })).rejects.toThrow('no input schema')
  await expect(find({ params: {}, output: {} })).rejects.toThrow('exactly one')
  const { tid } = await atmo.tool.tid({})
  expect(TID.validate(tid)).toBeTrue()
  expect(Math.abs(Date.parse((await atmo.tool.tid({ tid })).createdAt) - Date.now())).toBeLessThan(5000)
  expect(await atmo.tool.cid({ record: { text: 'hi' } })).toEqual({ cid: await recordCid({ text: 'hi' }) })
  expect(await atmo.tool.cid({ data: 'AA==' })).toEqual({ cid: 'bafkreidogqfzz75tpkmjzjke425xqcrmpcib2p5tg44hnbirumdbpl5adu' })
  expect(await atmo.tool.facets({ text: 'héllo @alice.test, @ghost.test #tag https://example.com [docs](https://d.test)' })).toEqual({
    text: 'héllo @alice.test, @ghost.test #tag https://example.com docs',
    facets: [
      { index: { byteStart: 7, byteEnd: 18 }, features: [{ $type: 'app.bsky.richtext.facet#mention', did: alice }] },
      { index: { byteStart: 32, byteEnd: 36 }, features: [{ $type: 'app.bsky.richtext.facet#tag', tag: 'tag' }] },
      { index: { byteStart: 37, byteEnd: 56 }, features: [{ $type: 'app.bsky.richtext.facet#link', uri: 'https://example.com' }] },
      { index: { byteStart: 57, byteEnd: 61 }, features: [{ $type: 'app.bsky.richtext.facet#link', uri: 'https://d.test' }] },
    ],
  })
  await expect(atmo.tool.get_blob({ repo: 'alice.test', cid: 'bafkreidogqfzz75tpkmjzjke425xqcrmpcib2p5tg44hnbirumdbpl5adu' })).rejects.toThrow('does not match its CID')
  expect([...w.items.keys()]).toEqual([])
  expect(w.seen.every(s => s.as === undefined && s.auth === undefined)).toBeTrue()
})

test('scripting: one consent for a whole batch, bulk creates in atomic chunks, pagination, typed escape hatch', async () => {
  const w = await signedIn(world())
  const atmo = sdk(w)
  await atmo.authorize([
    ['create_record', { collection: post, record: {} }],
    ['list_records', { collection: post }],
    ['space_create_record', { space: forum, collection: post, record: {}, asGroup: group }],
    ['space_list_records', { space: forum, asGroup: group }],
  ])
  expect(w.state.consents.slice(1)).toEqual([
    { did: alice, scope: [`repo?collection=${post}&action=create`] },
    { did: group, scope: [`space?spaceType=app.example.forum&skey=self&collection=${post}&action=create&action=read_self`] },
  ])
  const records = Array.from({ length: 450 }, (_, i) => ({ text: `note ${i}` }))
  expect((await atmo.createMany({ collection: post }, records)).written).toBe(450)
  const batches = w.seen.filter(s => s.method === 'com.atproto.repo.applyWrites')
  expect(batches.map(b => b.body.writes.length)).toEqual([200, 200, 50])
  expect(batches[0]!.body.writes[0]).toEqual({ $type: 'com.atproto.repo.applyWrites#create', collection: post, value: { $type: post, text: 'note 0' } })
  expect((await atmo.createMany({ collection: post, space: forum, asGroup: group }, records.slice(0, 3))).written).toBe(3)
  expect(w.seen.at(-1)).toMatchObject({ origin: host, as: group, method: 'com.atproto.space.applyWrites' })
  expect(w.state.consents).toHaveLength(3)
  let count = 0
  for await (const _ of atmo.paginate('list_records', { collection: post, limit: 100 })) count++
  expect(count).toBe(450)
  count = 0
  for await (const _ of atmo.paginate('list_records', { collection: post, limit: 100 }, { max: 120 })) count++
  expect(count).toBe(120)
  // A failed batch reports what was already written.
  w.state.fail = 'com.atproto.repo.applyWrites'
  expect(await atmo.createMany({ collection: post }, records).catch((e: { written: number }) => e.written)).toBe(0)
  w.state.fail = undefined
  // Typed atcute client: a proxied call asks for that one method at that one service.
  const appview = atmo.client({ proxy: 'did:web:api.bsky.app#bsky_appview' })
  const profile = await appview.get('app.bsky.actor.getProfile' as never, { params: { actor: 'bob.test' } } as never) as { ok: boolean; data: { proxied: string } }
  expect(profile.data.proxied).toBe('did:web:api.bsky.app#bsky_appview')
  expect(w.state.consents.at(-1)!.scope.at(-1)).toBe('rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=app.bsky.actor.getProfile')
  const before = w.seen.length
  for (const method of ['com.atproto.repo.deleteRecord', 'com.atproto.space.deleteSpace', 'com.atproto.repo.applyWrites', 'com.atproto.server.getServiceAuth', 'com.atproto.server.createAppPassword']) {
    await expect(atmo.client().post(method as never, { input: {} } as never)).rejects.toThrow('Method blocked')
  }
  await expect(sdk(w, { destructive: true }).client().get('com.atproto.server.getServiceAuth' as never, { params: {} } as never)).rejects.toThrow('Method blocked')
  expect(w.seen.length).toBe(before)
})

test('nothing secret is returned, logged or put in an error', async () => {
  const w = await signedIn(world(), ['repo:*'])
  const atmo = sdk(w)
  const out: unknown[] = [await atmo.accounts(), await atmo.permissions(), await atmo.tool.create_record({ collection: post, record: {} })]
  w.state.fail = 'com.atproto.repo.createRecord'
  out.push(describe(await atmo.tool.create_record({ collection: post, record: {} }).catch((e: unknown) => e)))
  out.push(describe(new Error('at-1 rt-1 boom')))
  const text = JSON.stringify(out)
  const stored = JSON.parse(w.items.get(`session:${alice}`)!) as StoredSession
  expect(text).not.toContain(stored.tokenSet.access_token)
  expect(text).not.toContain(stored.tokenSet.refresh_token!)
  expect(text).not.toContain('secret server detail')
  expect(out.at(-2)).toBe('XRPC failed: HTTP 501 MethodNotImplemented.')
  expect(out.at(-1)).toBe('Request failed. Check your connection and unlock the OS keychain, or log in again.')
  // The index of accounts holds no credential.
  expect(w.items.get('accounts')).not.toMatch(/token|dpop/i)
})
