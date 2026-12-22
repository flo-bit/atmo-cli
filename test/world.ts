// An offline world for tests: a keychain, identities, two PDSes, a group host and a browser, all in memory.
// The real `@atmo-dev/groups` client runs against it, so group calls exercise real routing and service auth.
import type { StoredSession } from '@atcute/oauth-node-client'
import { blobCid, recordCid } from '@atmo-dev/groups/space'
import { context } from '../auth'
import type { Ctx, OAuth, Vault } from '../core'

// The servers' own reading of a granted scope, written apart from the code under test and after
// the reference PDS: reads ignore collections, writes need one, `read` includes `read_self`.
type Need = { res: 'repo'; collection: string; action: string } | { res: 'rpc'; lxm: string; aud: string } | { res: 'blob'; type: string }
  | { res: 'space'; type: string; authority: string; key: string; action?: string; collection?: string; manage?: string }
export function allows(scope: string[], n: Need): boolean {
  return scope.some(raw => {
    const m = /^([a-z]+)(?::([^?]*))?(?:\?(.*))?$/.exec(raw)
    if (!m || m[1] !== n.res) return false
    const q = new URLSearchParams(m[3] ?? '')
    const pos = m[2] === undefined ? [] : [decodeURIComponent(m[2])]
    const any = (k: string, v: string, list = q.getAll(k)) => list.includes('*') || list.includes(v)
    if (n.res === 'repo') return any('collection', n.collection, [...pos, ...q.getAll('collection')]) && (!q.has('action') || q.getAll('action').includes(n.action))
    if (n.res === 'rpc') return any('lxm', n.lxm, [...pos, ...q.getAll('lxm')]) && any('aud', n.aud)
    if (n.res === 'blob') return [...pos, ...q.getAll('accept')].some(a => a === '*/*' || a === n.type || a === `${n.type.split('/')[0]}/*`)
    const type = pos[0] ?? q.get('spaceType')
    if (type !== '*' && type !== n.type) return false
    const authority = q.get('authority') ?? 'self' // tokens carry a resolved DID; a bare `self` matches nothing
    if (authority !== '*' && authority !== n.authority) return false
    if ((q.get('skey') ?? '*') !== '*' && q.get('skey') !== n.key) return false
    if (n.manage) return q.getAll('manage').includes(n.manage)
    const actions = q.has('action') ? q.getAll('action') : ['read', 'create', 'update', 'delete']
    if (n.action === 'read') return actions.includes('read')
    if (n.action === 'read_self') return actions.includes('read') || actions.includes('read_self')
    return actions.includes(n.action!) && any('collection', n.collection!)
  })
}

export const alice = 'did:plc:alice222222222222222222a' as const
export const bob = 'did:plc:bob22222222222222222222b' as const
export const group = 'did:plc:group222222222222222222g' as const
export const hostDid = 'did:web:groups.test'
export const host = 'https://groups.test'

export interface Seen { origin: string; method: string; as?: string; verb: string; body?: any; query: Record<string, string>; auth?: string }

export function world() {
  const items = new Map<string, string>()
  const vault: Vault = {
    async get({ name }) { return items.get(name) ?? null },
    async set({ name, value }) { items.set(name, value) },
    async delete({ name }) { return items.delete(name) },
  }
  const pds: Record<string, string> = { [alice]: 'https://pds.test', [bob]: 'https://pds2.test', [group]: host }
  const handles: Record<string, string> = { 'alice.test': alice, 'bob.test': bob, 'riders.groups.test': group }
  const doc = (did: string) => did === hostDid
    ? { id: did, service: [{ id: '#atgrp', type: 'AtmosphereGroupHost', serviceEndpoint: host }] }
    : { id: did, alsoKnownAs: [`at://${Object.keys(handles).find(h => handles[h] === did)}`], service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: pds[did] }] }
  const known = (did: string) => { if (did !== hostDid && !pds[did]) throw new Error('unknown did'); return doc(did) }
  const actors = {
    handleResolver: { async resolve(h: string) { if (!handles[h]) throw new Error('no handle'); return handles[h] } },
    didDocumentResolver: { async resolve(did: string) { return known(did) } },
    async resolve(id: string) {
      const did = handles[id] ?? id
      known(did)
      return { did, handle: Object.keys(handles).find(h => handles[h] === did) ?? 'handle.invalid', pds: pds[did] + '/' }
    },
  } as unknown as Ctx['actors']

  const seen: Seen[] = []
  const records = new Map<string, any>()            // public: did/collection/rkey
  const spaces = new Map<string, Map<string, any>>() // space uri -> repo/collection/rkey -> value
  const state = { browsing: Promise.resolve() as Promise<void>, opens: 0, consents: [] as { did: string; scope: string[] }[], fail: undefined as string | undefined, roles: ['admin'] as string[],
    member: undefined as string | undefined, expire: false, hook: undefined as ((method: string) => void) | undefined, switch: false, personMember: false, pages: undefined as ((cursor?: string) => unknown) | undefined, gate: undefined as Promise<void> | undefined, restoreSignal: undefined as AbortSignal | undefined, revoked: [] as string[], refreshes: [] as boolean[] }
  const blobs = new Map<string, Uint8Array>()
  let n = 0
  const json = (data: unknown, status = 200) => Response.json(data, { status })
  const err = (status: number, error: string) => json({ error, message: 'secret server detail' }, status)

  /** One XRPC call as it arrives at a server, already authenticated as `as` with `scope`. */
  async function serve(origin: string, as: string | undefined, scope: string[], url: URL, init: RequestInit = {}): Promise<Response> {
    const method = url.pathname.slice('/xrpc/'.length)
    const query = Object.fromEntries(url.searchParams)
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : init.body
    const auth = new Headers(init.headers).get('authorization') ?? undefined
    seen.push({ origin, method, as, verb: init.method ?? 'GET', body, query, auth })
    state.hook?.(method)
    if (state.gate) await state.gate
    if (init.signal?.aborted) throw init.signal.reason
    if (state.fail === method) return err(501, 'MethodNotImplemented')
    const ok = (n: Need) => as !== undefined && allows(scope, n)
    const proxy = new Headers(init.headers).get('atproto-proxy')
    if (proxy) return ok({ res: 'rpc', lxm: method, aud: proxy }) ? json({ proxied: proxy, accessJwt: 'leak', tokenCount: 3 }) : err(403, 'ScopeMissingError')

    // ---- public repository ----
    if (method === 'com.atproto.repo.listRecords') {
      if (state.pages && query.collection === 'app.example.paged') return json(state.pages(query.cursor))
      const all = [...records].filter(([k]) => k.startsWith(`${query.repo}/${query.collection}/`)).map(([k, value]) => ({ uri: `at://${k}`, value }))
      const start = Number(query.cursor ?? 0), size = Number(query.limit ?? 50)
      return json({ records: all.slice(start, start + size), ...(start + size < all.length && { cursor: String(start + size) }) })
    }
    if (method === 'com.atproto.repo.getRecord') {
      const value = records.get(`${query.repo}/${query.collection}/${query.rkey}`)
      return value ? json({ uri: `at://${query.repo}/${query.collection}/${query.rkey}`, value }) : err(400, 'RecordNotFound')
    }
    if (method === 'com.atproto.sync.getBlob') return new Response(blobs.get(query.cid!) ?? new Uint8Array([1, 2, 3]))
    if (method === 'com.atproto.repo.createRecord' || method === 'com.atproto.repo.applyWrites') {
      if (body.repo !== as) return err(400, 'InvalidRequest')
      const writes = body.writes ?? [{ $type: '#create', collection: body.collection, rkey: body.rkey, value: body.record }]
      for (const w of writes) if (!ok({ res: 'repo', collection: w.collection, action: w.$type.endsWith('#create') ? 'create' : 'update' })) return err(403, 'ScopeMissingError')
      const results = writes.map((w: any) => {
        const rkey = w.rkey ?? `rk${++n}`
        records.set(`${as}/${w.collection}/${rkey}`, w.value)
        return { uri: `at://${as}/${w.collection}/${rkey}`, cid: 'bafyfake' }
      })
      return json(body.writes ? (state.fail === 'results' ? {} : { results, commit: { rev: 'r1' } }) : results[0])
    }
    if (method === 'com.atproto.repo.uploadBlob') {
      const type = new Headers(init.headers).get('content-type')!
      if (!ok({ res: 'blob', type })) return err(403, 'ScopeMissingError')
      return json({ blob: { $type: 'blob', ref: { $link: 'bafkreidogqfzz75tpkmjzjke425xqcrmpcib2p5tg44hnbirumdbpl5adu' }, mimeType: type, size: 1 } })
    }
    if (method === 'com.atproto.server.getServiceAuth') {
      return ok({ res: 'rpc', lxm: query.lxm!, aud: query.aud! }) ? json({ token: `svc|${as}|${query.aud}|${query.lxm}` }) : err(403, 'ScopeMissingError')
    }

    // ---- spaces ----
    if (/^com\.atproto\.(space|memberspace)\./.test(method)) {
      if (!as) return err(401, 'AuthMissing')
      const uri: string = body?.space ?? query.space
      const [, authority, type, key] = /^at:space\/([^/]+)\/([^/]+)\/([^/]+)$/.exec(uri ?? '') ?? []
      const grant = (q: string) => { const p = new URLSearchParams(q); return ok({ res: 'space', type: type!, authority: authority!, key: key!, action: p.get('manage') ? undefined : p.get('action') ?? undefined, collection: p.get('collection') ?? undefined, manage: p.get('manage') ?? undefined }) && (!p.get('manage') || !p.get('action') || ok({ res: 'space', type: type!, authority: authority!, key: key!, action: p.get('action')! })) }
      if (method === 'com.atproto.space.listSpaces') {
        // A PDS needs a grant as wide as the listing. A group host lists whatever the scope reads.
        if (origin !== host && !ok({ res: 'space', type: query.spaceType ?? '*', authority: query.spaceDid ?? '*', key: '*', action: 'read_self' })) return err(403, 'ScopeMissingError')
        return json({ spaces: [...spaces.keys()].filter(s => !query.spaceType || s.includes(`/${query.spaceType}/`)).map(space => ({ space })) })
      }
      if (method === 'com.atproto.space.createSpace') {
        const made = `at:space/${as}/${body.spaceType}/${body.skey ?? 'key1'}`
        if (!ok({ res: 'space', type: body.spaceType, authority: as, key: body.skey ?? '*', manage: 'create' })) return err(403, 'ScopeMissingError')
        spaces.set(made, new Map([['policy', body.policy]]))
        return json({ space: made })
      }
      const store = spaces.get(uri)
      if (method === 'com.atproto.space.getSpace') return !grant('action=read_self') ? err(403, 'ScopeMissingError') : authority !== as || !store ? err(400, 'SpaceNotFound') : json({ space: uri, policy: store.get('policy') })
      if (method === 'com.atproto.memberspace.listMembers') return grant('action=read_self') ? json({ members: store?.get('members') ?? [] }) : err(403, 'ScopeMissingError')
      if (method === 'com.atproto.memberspace.putMembers' || method === 'com.atproto.memberspace.removeMembers') {
        if (!grant('action=read_self&manage=update')) return err(403, 'ScopeMissingError')
        const current: any[] = store?.get('members') ?? []
        store?.set('members', body.members ? [...current, ...body.members] : current.filter(m => !body.dids.includes(m.did)))
        return json({})
      }
      if (method === 'com.atproto.space.listRecords' || method === 'com.atproto.space.getRecord') {
        if (query.repo !== as) return err(400, 'RepoNotFound')
        if (!grant('action=read_self')) return err(403, 'ScopeMissingError')
        if (method.endsWith('getRecord')) {
          const value = store?.get(`${as}/${query.collection}/${query.rkey}`)
          return value ? json({ uri: `${uri}/${as}/${query.collection}/${query.rkey}`, cid: await recordCid(value), value }) : err(400, 'RecordNotFound')
        }
        const out = []
        for (const [k, value] of store ?? []) {
          const [repo, collection, rkey] = k.split('/')
          if (repo === as && (!query.collection || collection === query.collection)) out.push({ collection, rkey, cid: await recordCid(value), value })
        }
        return json({ records: out })
      }
      if (method === 'com.atproto.space.getBlob') return query.repo === as && grant('action=read_self') ? new Response(new Uint8Array([0])) : err(400, 'RepoNotFound')
      if (['com.atproto.space.createRecord', 'com.atproto.space.applyWrites', 'com.atproto.space.putRecord', 'com.atproto.space.deleteRecord'].includes(method)) {
        if (body.repo !== as) return err(400, 'InvalidRequest')
        const writes = body.writes ?? [{ $type: method.endsWith('deleteRecord') ? '#delete' : '#create', collection: body.collection, rkey: body.rkey, value: body.record }]
        for (const w of writes) if (!grant(`collection=${w.collection}&action=${w.$type.split('#')[1]}`)) return err(403, 'ScopeMissing')
        // A group host checks the approving member's roles at every write.
        if (origin === host && !state.roles.includes('admin')) return err(403, 'Forbidden')
        if (!spaces.has(uri)) spaces.set(uri, new Map())
        const results = []
        for (const w of writes) {
          const rkey = w.rkey ?? `rk${++n}`
          const k = `${as}/${w.collection}/${rkey}`
          if (w.$type.endsWith('#delete')) { spaces.get(uri)!.delete(k); results.push({}); continue }
          if (w.$type.endsWith('#create') && spaces.get(uri)!.has(k)) return err(400, 'RecordAlreadyExists')
          if (w.$type.endsWith('#update') && !spaces.get(uri)!.has(k)) return err(400, 'RecordNotFound')
          spaces.get(uri)!.set(k, w.value)
          results.push({ uri: `${uri}/${k}`, cid: await recordCid(w.value) })
        }
        return json(body.writes ? { results } : results[0])
      }
    }

    if (method === 'com.atproto.server.describeServer' && origin !== host) return json({ did: `did:web:${new URL(origin).host}` })
    // ---- group host: its own methods, called with a person's service auth ----
    if (origin === host) {
      if (method === 'com.atproto.server.describeServer') return json({ did: hostDid })
      const [, caller, aud, lxm] = /^Bearer svc\|([^|]+)\|([^|]+)\|([^|]+)$/.exec(auth ?? '') ?? []
      if (!caller || aud !== `${hostDid}#atgrp` || lxm !== method) return err(401, 'MissingJwt')
      seen.at(-1)!.as = `service-auth:${caller}`
      const g = { did: group, handle: 'riders.groups.test', displayName: 'Riders', memberCount: 2, viewer: { member: caller === alice, roles: caller === alice ? state.roles.map(role => ({ role })) : [], actions: ['admit'] } }
      if (method === 'org.atgrp.internal.getGroup') return json({ group: g, spaces: [{ uri: `at:space/${group}/app.example.forum/self`, spaceType: 'app.example.forum', policy: { $type: 'org.atgrp.policy', publicRead: false, unlisted: false, grants: [{ role: 'member', read: true, write: true, permissions: [] }] } }] })
      if (method === 'org.atgrp.internal.getActorGroups') return json({ groups: [g] })
      if (method === 'org.atgrp.internal.listMembers') {
        const all = [alice, bob].map(did => ({ actor: { did, handle: did === alice ? 'alice.test' : 'bob.test' }, roles: [{ role: 'member' }] }))
        const start = Number(query.cursor ?? 0)
        return json({ members: all.slice(start, start + 1), ...(start === 0 && { cursor: '1' }) })
      }
      if (method === 'org.atgrp.internal.listSpaceRecords') {
        const value = { $type: 'app.example.post', text: 'members only' }
        return json({ records: [{ uri: `${query.space}/${bob}/app.example.post/p1`, cid: await recordCid(value), repo: bob, value, createdAt: '2026-12-01T00:00:00.000Z' }] })
      }
      if (method === 'org.atgrp.requestJoin') return json({ status: 'admitted', membership: { uri: `at:space/${group}/org.atgrp.members/self/${group}/org.atgrp.membership/${caller}`, cid: 'bafyfake' } })
      if (method === 'org.atgrp.leaveGroup') return json({})
      if (method === 'org.atgrp.internal.getViewer') return json({ actor: { did: caller, canCreateGroup: true } })
      if (method === 'org.atgrp.internal.createGroup') return json({ did: group, meta: `at:space/${group}/org.atgrp.meta/self`, members: `at:space/${group}/org.atgrp.members/self` })
    }
    return err(501, 'MethodNotImplemented')
  }

  /** Anonymous network: no credentials ever reach here except explicit service auth. */
  const net = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input)
    if (!Object.values(pds).includes(url.origin)) throw new Error(`unexpected request to ${url.origin}`)
    return serve(url.origin, undefined, [], url, init)
  }) as typeof fetch

  /** What a server grants for what was asked. A group host narrows to the member's roles. */
  let granting = (did: string, asked: string[]) => asked
  /** A server writes the account's DID where a space scope says, or implies, `authority=self`. */
  const issue = (did: string, asked: string[]) => asked.map(s => {
    if (!/^space[:?]/.test(s)) return s
    const [head, query = ''] = s.split('?')
    const q = new URLSearchParams(query)
    if ((q.get('authority') ?? 'self') === 'self') q.set('authority', did)
    return `${head}?${decodeURIComponent(q.toString())}`
  })
  const connect: Ctx['connect'] = (store, scope, id): OAuth => {
    let disposed = false
    let member: string | undefined
    const mint = (did: string, scope: string) => ({ tokenSet: { sub: did, aud: pds[did], iss: pds[did], scope, access_token: `at-${++n}`, refresh_token: `rt-${n}` }, dpopKey: {}, authMethod: {} }) as unknown as StoredSession
    const session = (did: string) => ({
      did: did as never,
      async handle(pathname: string, init?: RequestInit) {
        if (disposed) throw new Error('OAuth client used after disposal')
        let stored = await store.get(id)
        if (!stored) throw new Error('no session')
        if (state.expire) {
          // A 401 mid-call: the token is rotated and stored whatever the caller's signal says, as atcute does.
          state.expire = false
          state.refreshes.push(init?.signal?.aborted ?? false)
          stored = mint(did, stored.tokenSet.scope)
          await store.set(id, stored)
        }
        return serve(pds[did]!, did, stored.tokenSet.scope.split(' '), new URL(pathname, pds[did]), init)
      },
    })
    let pending: string | undefined
    return {
      [Symbol.dispose]() { disposed = true },
      member: () => member,
      async authorize({ target, redirectUri }) {
        pending = target.identifier
        state.consents.push({ did: pending, scope })
        return { url: new URL(`https://auth.test/authorize?redirect=${encodeURIComponent(redirectUri)}&state=st${state.consents.length}`), stateId: `st${state.consents.length}` }
      },
      async callback(params) {
        if (params.get('error')) throw new Error('denied')
        const did = pending!
        // A group host names whoever approved. Here that is the member the session is kept for.
        member = did === group ? state.member ?? /^group:(.+):did:plc:group/.exec(id)?.[1] : state.personMember ? state.member : undefined
        if (member === '') member = undefined
        await store.set(id, mint(did, ['atproto', ...granting(did, issue(did, scope))].join(' ')))
        return { session: session(did) }
      },
      async restore(sid, options) {
        state.restoreSignal = options?.signal
        const stored = await store.get(sid)
        if (!stored) throw new Error('no session')
        return session(stored.tokenSet.sub)
      },
      async revoke(sid) { state.revoked.push(sid); await store.delete(sid) },
    }
  }

  /** The person at the browser: approves, or picks an account first. */
  let browse = async (url: string) => {
    state.opens++
    const u = new URL(url)
    if (u.origin === 'https://auth.test') {
      await fetch(`${u.searchParams.get('redirect')}?state=${u.searchParams.get('state')}&code=ok`)
    }
  }
  const ctx = context({
    vault, lockPath: ':memory:', fetch: net, actors, connect,
    lexicons: { resolve: async id => { const d = lexicons[id]; if (!d) throw new Error('no lexicon'); return d as never } },
    open: async url => { state.browsing = browse(url).catch(() => {}) },
  })
  const lexicons: Record<string, unknown> = {
    'app.example.note': { lexicon: 1, id: 'app.example.note', defs: { main: { type: 'record', key: 'tid', record: { type: 'object', required: ['text'], properties: { text: { type: 'string', maxLength: 5 }, tag: { type: 'ref', ref: 'app.example.defs#tag' } } } } } },
    'app.example.defs': { lexicon: 1, id: 'app.example.defs', defs: { tag: { type: 'object', required: ['name'], properties: { name: { type: 'string' } } } } },
    'app.example.find': { lexicon: 1, id: 'app.example.find', defs: { main: { type: 'query', parameters: { type: 'params', required: ['q'], properties: { q: { type: 'string' }, limit: { type: 'integer', maximum: 10 } } }, output: { encoding: 'application/json', schema: { type: 'object', required: ['hits'], properties: { hits: { type: 'array', items: { type: 'string' } } } } } } } },
  }
  return {
    ctx, items, seen, records, spaces, pds, handles,
    state,
    /** Stores a public blob and answers its CID. */
    async blob(data: Uint8Array) { const c = await blobCid(data); blobs.set(c, data); return c },
    set granting(fn: typeof granting) { granting = fn },
    set browse(fn: typeof browse) { browse = fn },
    scope: (name: string) => (JSON.parse(items.get(name)!) as StoredSession).tokenSet.scope.split(' '),
    /** Requests that carried a person's OAuth session or service auth, by method. */
    methods: (from = 0) => seen.slice(from).map(s => s.method),
  }
}
export type World = ReturnType<typeof world>
