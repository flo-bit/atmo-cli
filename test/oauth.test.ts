// The real atcute OAuth client against a mock transport: what the in-memory world replaces.
import { expect, test } from 'bun:test'
import { generateDpopKey } from '@atcute/oauth-crypto'
import type { StoredSession } from '@atcute/oauth-node-client'
import { accounts, context, egress, execute, logout } from '../auth'
import { alice, group, host, world } from './world'

const post = 'app.example.post'

/** A PDS or group host that is its own authorization server, speaking just enough OAuth. */
function server(origin: string, sub: string, hooks: { onToken?: () => void; member?: string } = {}) {
  const log: string[] = []
  let valid = 'at-rotated-elsewhere' // the stored access token is no longer accepted
  let spent = 0
  const json = (data: unknown, status = 200, headers: Record<string, string> = {}) => Response.json(data, { status, headers: { 'dpop-nonce': 'n1', ...headers } })
  const pars = new Map<string, { redirect: string; state: string }>()
  const handle = async (url: URL, init: RequestInit = {}): Promise<Response> => {
    log.push(url.pathname)
    if (url.pathname === '/oauth/par') {
      const form = new URLSearchParams(String(init.body ?? ''))
      const uri = `urn:par:${pars.size + 1}`
      pars.set(uri, { redirect: form.get('redirect_uri')!, state: form.get('state')! })
      return json({ request_uri: uri, expires_in: 60 }, 201)
    }
    if (url.pathname === '/.well-known/oauth-protected-resource') return json({ resource: origin, authorization_servers: [origin] })
    if (url.pathname === '/.well-known/oauth-authorization-server') return json({
      issuer: origin, authorization_endpoint: `${origin}/oauth/authorize`, token_endpoint: `${origin}/oauth/token`,
      pushed_authorization_request_endpoint: `${origin}/oauth/par`, revocation_endpoint: `${origin}/oauth/revoke`,
      response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'], code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'], scopes_supported: ['atproto'], dpop_signing_alg_values_supported: ['ES256'],
      authorization_response_iss_parameter_supported: true, require_pushed_authorization_requests: true, client_id_metadata_document_supported: true,
    })
    if (url.pathname === '/oauth/token') {
      spent++
      hooks.onToken?.()
      valid = `at-new-${spent}`
      const scope = new Headers(init.headers).get('x-test-scope') ?? `atproto repo:${post}?action=create`
      return json({ access_token: valid, refresh_token: `rt-new-${spent}`, token_type: 'DPoP', expires_in: 3600, sub, scope, ...(hooks.member && { member: hooks.member }) })
    }
    if (url.pathname === '/oauth/revoke') return json({})
    const auth = new Headers(init.headers).get('authorization')
    if (auth !== `DPoP ${valid}`) return json({ error: 'invalid_token' }, 401, { 'www-authenticate': 'DPoP error="invalid_token"' })
    return json({ uri: `at://${sub}/${post}/1`, cid: 'bafyfake' })
  }
  return { log, handle, spent: () => spent, par: (uri: string) => pars.get(uri)! }
}

async function setup(sub: string, origin: string, name: string, hooks: Parameters<typeof server>[2], expired = false) {
  const w = world()
  const s = server(origin, sub, hooks)
  const net = (async (input: string | URL | Request, init?: RequestInit) => {
    // atcute's DPoP layer sends a Request object.
    const req = input instanceof Request ? input : undefined
    const url = new URL(req ? req.url : input as string | URL)
    const headers = new Headers(req ? req.headers : init?.headers)
    const signal = req?.signal ?? init?.signal
    if (signal?.aborted) throw signal.reason
    if (url.origin === origin && (url.pathname.startsWith('/oauth/') || url.pathname.startsWith('/.well-known/oauth') || headers.has('dpop'))) return s.handle(url, { headers, body: req ? await req.clone().text() : init?.body })
    return w.ctx.fetch(input, init)
  }) as typeof fetch
  // The real OAuth client (no `connect` override), with the world's keychain and identities.
  const { connect: _, groups: __, fetch: ___, ...rest } = w.ctx
  const ctx = context({ ...rest, fetch: net })
  // `atp` is the mark this code writes after verifying a session.
  const session = (did: string, at: string, scope: string, atp: object): StoredSession => ({
    ...{ atp }, dpopKey: key, authMethod: { method: 'none' },
    tokenSet: { iss: at, aud: at, sub: did as never, scope: scope as never, access_token: 'at-old', refresh_token: 'rt-old', token_type: 'DPoP', issued_at: Date.now() - 7200_000, expires_at: Date.now() + (expired ? -1000 : 3600_000) },
  })
  const key = await generateDpopKey(['ES256'])
  w.items.set('accounts', JSON.stringify({ active: alice, accounts: [{ did: alice }], groups: { [`group:${alice}:${group}`]: { asked: [`repo:${post}?action=create`] } } }))
  w.items.set(`session:${alice}`, JSON.stringify(session(alice, 'https://pds.test', `atproto repo:${post}?action=create`, { person: true })))
  if (name.startsWith('group:')) w.items.set(name, JSON.stringify(session(sub, origin, `atproto repo:${post}?action=create`, { member: alice, host: origin })))
  return { w, s, ctx, tokens: (n = name) => (JSON.parse(w.items.get(n)!) as StoredSession).tokenSet }
}

test('a 401 mid-call rotates the token and stores it even when the call is cancelled during the rotation', async () => {
  const abort = new AbortController()
  const { s, ctx, tokens } = await setup(alice, 'https://pds.test', `session:${alice}`, { onToken: () => abort.abort(new Error('cancelled')) })
  // The stored access token is rejected, atcute refreshes, and the caller cancels while the single-use refresh token is being spent.
  await expect(execute(ctx, 'create_record', { collection: post, record: {} }, { signal: abort.signal })).rejects.toThrow()
  expect(s.spent()).toBe(1)
  expect(tokens()).toMatchObject({ access_token: 'at-new-1', refresh_token: 'rt-new-1' })
  // The next call uses the stored rotation: no replay of the spent token, no new login.
  expect(await execute(ctx, 'create_record', { collection: post, record: {} })).toMatchObject({ cid: 'bafyfake' })
  expect(s.spent()).toBe(1)
})

test('a call cancelled before the rotation starts spends nothing', async () => {
  const { s, ctx, tokens } = await setup(alice, 'https://pds.test', `session:${alice}`, {})
  await expect(execute(ctx, 'create_record', { collection: post, record: {} }, { signal: AbortSignal.abort(new Error('early')) })).rejects.toThrow('early')
  expect(s.spent()).toBe(0)
  expect(tokens().refresh_token).toBe('rt-old')
})

test('a group session is used only while its host names the signed-in member as the one who approved it', async () => {
  const name = `group:${alice}:${group}`
  const ok = await setup(group, host, name, { member: alice }, true)
  expect(await execute(ok.ctx, 'create_record', { collection: post, record: {}, asGroup: group })).toMatchObject({ uri: `at://${group}/${post}/1` })
  expect(ok.tokens(name).refresh_token).toBe('rt-new-1')
  // The host says someone else approved this session: it is revoked and removed, and nothing is sent as the group.
  // The rotated token is refused before it is stored; atcute revokes it and drops the session.
  for (const member of ['did:plc:mallory2222222222222222m', undefined]) {
    const other = await setup(group, host, name, { member }, true)
    await expect(execute(other.ctx, 'create_record', { collection: post, record: {}, asGroup: group })).rejects.toThrow('not bound to this member')
    expect(other.w.items.has(name)).toBeFalse()
    expect(other.s.log.filter(p => p.startsWith('/xrpc/'))).toEqual([])
    expect(other.s.log).toContain('/oauth/revoke')
  }
})

test('outbound policy: public HTTPS names that resolve to public addresses, for identity and OAuth alike', async () => {
  const asked: string[] = []
  const get = (async (input: string | URL | Request) => { asked.push(String(input)); return new Response('ok') }) as typeof fetch
  const dns: Record<string, string[]> = { 'pds.example': ['93.184.216.34'], 'rebind.example': ['93.184.216.34', '10.0.0.5'], 'internal.example': ['192.168.1.4'], 'v6.example': ['fd00::1'], 'meta.example': ['169.254.169.254'], 'cgnat.example': ['100.64.0.1'], 'mapped.example': ['::ffff:127.0.0.1'], 'gone.example': [] }
  const guarded = egress(get, async h => (dns[h] ?? []).map(address => ({ address })))
  expect(await (await guarded('https://pds.example/x')).text()).toBe('ok')
  for (const url of ['https://rebind.example/', 'https://internal.example/', 'https://v6.example/', 'https://meta.example/', 'https://cgnat.example/', 'https://mapped.example/', 'https://gone.example/',
    'http://pds.example/', 'https://pds.example:8443/', 'https://127.0.0.1/', 'https://localhost/', 'https://u:p@pds.example/']) {
    await expect(guarded(url)).rejects.toThrow('non-public address')
  }
  expect(asked).toEqual(['https://pds.example/x'])
  // The real OAuth client is given this policy too: discovery at a private address never leaves.
  const { w } = await setup(alice, 'https://pds.test', `session:${alice}`, {})
  const seen: string[] = []
  const { connect: _, groups: __, fetch: ___, ...rest } = w.ctx
  const ctx = context({ ...rest, fetch: (async (input: string | URL | Request) => { seen.push(String(input)); return Response.json({}) }) as typeof fetch })
  const stored = JSON.parse(w.items.get(`session:${alice}`)!) as StoredSession
  stored.tokenSet.iss = 'https://10.0.0.9'
  w.items.set(`session:${alice}`, JSON.stringify(stored))
  await expect(execute(ctx, 'create_record', { collection: post, record: {} })).rejects.toThrow()
  expect(seen.filter(u => u.includes('10.0.0.9'))).toEqual([])
})

test('a 401 in the middle of a group call: the rotated token is verified before the retry, and a bad one is never used', async () => {
  const name = `group:${alice}:${group}`
  // The stored access token is rejected mid-call. The host rotates and still names the member: the retry goes out.
  const ok = await setup(group, host, name, { member: alice })
  expect(await execute(ok.ctx, 'create_record', { collection: post, record: {}, asGroup: group })).toMatchObject({ cid: 'bafyfake' })
  expect(ok.s.log.filter(p => p.startsWith('/xrpc/'))).toHaveLength(2)
  expect(JSON.parse(ok.w.items.get(name)!)).toMatchObject({ atp: { member: alice, host }, tokenSet: { refresh_token: 'rt-new-1' } })
  // The rotation names someone else: nothing is stored, the write is not retried with that token.
  const bad = await setup(group, host, name, { member: 'did:plc:mallory2222222222222222m' })
  const out = await execute(bad.ctx, 'create_record', { collection: post, record: {}, asGroup: group }).catch((e: unknown) => e)
  expect(out).toBeInstanceOf(Error)
  expect(bad.s.log.filter(p => p.startsWith('/xrpc/'))).toHaveLength(1) // only the rejected first attempt
  expect(bad.w.items.get(name) ?? '').not.toContain('rt-new-1')
})

test('consent callback: a grant the host says another member approved is refused before it is stored, cancelled or not', async () => {
  const name = `group:${alice}:${group}`
  const approve = (s: Awaited<ReturnType<typeof setup>>['s'], then = () => {}) => async (url: string) => {
    // The browser: an approval sends it straight back to the loopback callback.
    const request = s.par(new URL(url).searchParams.get('request_uri') ?? '')
    void fetch(`${request.redirect}?state=${request.state}&code=ok&iss=${encodeURIComponent(host)}`).catch(() => {}).then(then)
  }
  for (const cancel of [false, true]) {
    const { w, s, ctx } = await setup(group, host, name, { member: 'did:plc:bob22222222222222222222b' })
    w.items.delete(name)
    const abort = new AbortController()
    const open = approve(s, () => { if (cancel) abort.abort(new Error('cancelled')) })
    const out = await execute({ ...ctx, open }, 'create_record', { collection: post, record: {}, asGroup: group }, { signal: abort.signal }).catch((e: unknown) => e)
    expect(out).toBeInstanceOf(Error)
    expect(s.spent()).toBe(1)
    expect(w.items.has(name)).toBeFalse()
    expect(s.log.filter(p => p.startsWith('/xrpc/'))).toEqual([])
    // The next call finds nothing left over: it has to ask again, and here nobody approves.
    const again = await execute({ ...ctx, open: async () => {} }, 'create_record', { collection: post, record: {}, asGroup: group }, { signal: AbortSignal.timeout(300) }).catch((e: unknown) => e)
    expect(again).toBeInstanceOf(Error)
    expect(s.log.filter(p => p === '/oauth/par')).toHaveLength(2)
    expect(s.log.filter(p => p.startsWith('/xrpc/'))).toEqual([])
  }
  // The same flow with the right member is stored with its mark and used.
  const { w, s, ctx } = await setup(group, host, name, { member: alice })
  w.items.delete(name)
  expect(await execute({ ...ctx, open: approve(s) }, 'create_record', { collection: post, record: {}, asGroup: group })).toMatchObject({ cid: 'bafyfake' })
  expect(JSON.parse(w.items.get(name)!).atp).toEqual({ member: alice, host })
})

test('a group-issued grant never lands in a person slot', async () => {
  // A server that names a `member` is a group host. Its token is refused for session:<did>.
  const { w, s, ctx } = await setup(alice, 'https://pds.test', `session:${alice}`, { member: alice }, true)
  await expect(execute(ctx, 'create_record', { collection: post, record: {} })).rejects.toThrow()
  expect(s.log.filter(p => p.startsWith('/xrpc/'))).toEqual([])
  expect(w.items.get(`session:${alice}`) ?? '').not.toContain('rt-new-1')
})

test('a session stored without a verification mark is not used as it is', async () => {
  const name = `group:${alice}:${group}`
  const g = await setup(group, host, name, { member: alice })
  const unmarked = JSON.parse(g.w.items.get(name)!); delete unmarked.atp
  g.w.items.set(name, JSON.stringify(unmarked))
  await expect(execute(g.ctx, 'create_record', { collection: post, record: {}, asGroup: group })).rejects.toThrow('was not verified for this member')
  expect(g.w.items.has(name)).toBeFalse()
  expect(g.s.log.filter(p => p.startsWith('/xrpc/'))).toEqual([])
  // A person's unmarked session (from before marks existed) is refreshed, and so verified, before its first use.
  const p = await setup(alice, 'https://pds.test', `session:${alice}`, {})
  const old = JSON.parse(p.w.items.get(`session:${alice}`)!); delete old.atp
  p.w.items.set(`session:${alice}`, JSON.stringify(old))
  await execute(p.ctx, 'create_record', { collection: post, record: {} })
  expect(p.s.log.indexOf('/oauth/token')).toBeGreaterThan(-1)
  expect(p.s.log.indexOf('/oauth/token')).toBeLessThan(p.s.log.findIndex(x => x.startsWith('/xrpc/')))
  expect(JSON.parse(p.w.items.get(`session:${alice}`)!).atp).toEqual({ person: true })
})

test('the right member approves and the call is cancelled during the keychain write: logout still finds and revokes the session', async () => {
  const name = `group:${alice}:${group}`
  const { w, s, ctx } = await setup(group, host, name, { member: alice })
  w.items.delete(name)
  w.items.set('accounts', JSON.stringify({ active: alice, accounts: [{ did: alice }], groups: {} }))
  const abort = new AbortController()
  const set = ctx.vault.set.bind(ctx.vault)
  ctx.vault.set = async o => { await set(o); if (o.name === name) abort.abort(new Error('cancelled')) }
  const open = async (url: string) => {
    const request = s.par(new URL(url).searchParams.get('request_uri') ?? '')
    void fetch(`${request.redirect}?state=${request.state}&code=ok&iss=${encodeURIComponent(host)}`).catch(() => {})
  }
  await expect(execute({ ...ctx, open }, 'create_record', { collection: post, record: {}, asGroup: group }, { signal: abort.signal })).rejects.toThrow()
  // A valid, correctly marked session was stored. The index names it, so nothing is hidden.
  expect(JSON.parse(w.items.get(name)!).atp).toEqual({ member: alice, host })
  expect(Object.keys(JSON.parse(w.items.get('accounts')!).groups)).toEqual([name])
  expect((await accounts(ctx))[0]!.groups).toEqual([group])
  expect(s.log.filter(p => p.startsWith('/xrpc/'))).toEqual([])
  const revocations = s.log.filter(p => p === '/oauth/revoke').length
  await logout(ctx, alice, true)
  expect(w.items.has(name)).toBeFalse()
  expect(s.log.filter(p => p === '/oauth/revoke').length).toBe(revocations + 1)
  expect([...w.items.keys()]).toEqual(['accounts'])
})
