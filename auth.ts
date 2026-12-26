// Accounts, keychain sessions, browser consent, and running one tool call as one explicit identity.
import { Database } from 'bun:sqlite'
import { lookup as dnsLookup } from 'node:dns/promises'
import { isIP } from 'node:net'
import { homedir } from 'node:os'
import {
  CompositeDidDocumentResolver, CompositeHandleResolver, LocalActorResolver, FailedHandleResolutionError, HandleResolutionError,
  PlcDidDocumentResolver, WebDidDocumentResolver, WellKnownHandleResolver,
} from '@atcute/identity-resolver'
import { NodeDnsHandleResolver } from '@atcute/identity-resolver-node'
import { LexiconSchemaResolver } from '@atcute/lexicon-resolver'
import { NodeDnsLexiconAuthorityResolver } from '@atcute/lexicon-resolver-node'
import { isDid, type Did } from '@atcute/lexicons/syntax'
import { MemoryStore, OAuthClient, type StoredSession, type StoredState } from '@atcute/oauth-node-client'
import { createGroups, originRefusal } from '@atmo-dev/groups'
import { Failure, current, result, type Account, type Ctx, type Env, type OAuth, type Plan, type Raw, type Session, type SessionStore, type Vault } from './core'
import { picture as pictureOf, profile, resolve, verifyGroup } from './helpers'
import { compare, covers, fold, unique, unknownSet } from './scopes'
import { prepare } from './tools'
import { browser } from './ui'

// Keep the original keychain service, session marker and lock path across the rename.
const SERVICE = 'atp-cli'
const INDEX = 'accounts'
const LEGACY = 'oauth-session'
const personKey = (did: string) => `session:${did}`
const groupKey = (member: string, group: string) => `group:${member}:${group}`
const groupsOf = (index: Index, member: string) => Object.keys(index.groups).filter(k => k.startsWith(`group:${member}:`))
/**
 * Who a stored session was verified for, written with it. A session without a mark was never
 * verified by this code and is not used as it is.
 */
type Mark = { person: true } | { member: string; host: string }
type Marked = StoredSession & { atp?: Mark }
const stored = (raw: string) => JSON.parse(raw) as Marked

/** Non-secret bookkeeping: remembered accounts, the default one, and what each group session was asked for. */
export interface Index { active?: Did; accounts: Account[]; groups: Record<string, { asked: string[] }> }

// A crash releases SQLite's OS lock. No session data is written to the file.
export function lock(path = `${homedir()}/.atp-cli.lock.sqlite`) {
  const db = new Database(path)
  try { db.run('BEGIN EXCLUSIVE'); return db }
  catch (e) {
    db.close()
    if (e instanceof Error && 'code' in e && e.code === 'SQLITE_BUSY') throw new Busy('Another atmo operation is in progress.')
    throw e
  }
}
class Busy extends Failure {}

async function acquire(path?: string) {
  const until = performance.now() + 2000
  for (;;) {
    current.getStore()?.throwIfAborted()
    try { return lock(path) }
    catch (e) {
      if (!(e instanceof Busy) || performance.now() >= until) throw e
      await Bun.sleep(50)
    }
  }
}

/**
 * The session store for one keychain item. Every read and write is compared against the exact
 * keychain value this operation started from, so a stale process can neither overwrite nor delete
 * a newer session. Every token a server issues (sign-in, refresh, a rotation after a 401) passes
 * `verify` and the grant check BEFORE it is written: a refused token is never stored and never
 * used. A grant is compared by meaning with what was asked: one that adds anything is refused;
 * one that withholds something is refused unless `narrowing` (a group host narrows to the
 * approving member's roles). `listed` runs after those checks and before the write, and `kept`
 * after it: the index names a slot before the slot holds a token, so no stored session is ever
 * out of reach of logout, whatever happens in between.
 */
export interface Slot { narrowing?: boolean; verify?: (value: StoredSession) => Mark; listed?: () => Promise<void>; kept?: () => Promise<void> }
export function plan(vault: Vault, name: string, sub: string, raw: string | null, grants: string[], options: Slot = {}) {
  let saved: Marked | undefined = raw ? stored(raw) : undefined
  async function check() {
    if (await vault.get({ service: SERVICE, name }) !== raw) throw new Failure('Session changed. Retry with the current account.')
  }
  const sessions: SessionStore & { current(): Marked | undefined } = {
    current: () => saved,
    async get(id) { await check(); return id === name ? saved : undefined },
    async set(id, value) {
      if (id !== name || value.tokenSet.sub !== sub) throw new Failure('Account mismatch.')
      const mark = options.verify?.(value)
      const outcome = compare(grants, value.tokenSet.scope.split(' '), sub)
      if (outcome === 'widened' || (outcome === 'narrowed' && !options.narrowing)) throw new Failure('Unexpected permission grant.')
      await check()
      await options.listed?.()
      const marked: Marked = { ...value, ...(mark && { atp: mark }) }
      const next = JSON.stringify(marked)
      await vault.set({ service: SERVICE, name, value: next })
      raw = next
      saved = marked
      await options.kept?.()
    },
    async delete(id) { if (id === name) await sessions.clear() },
    async clear() { await check(); await vault.delete({ service: SERVICE, name }); raw = null; saved = undefined },
  }
  return sessions
}

const origin = (url: string) => { try { return new URL(url).origin } catch { return undefined } }
/** A person's session: never one a group host issued. A group host names a `member` in every token response. */
const personal = (oauth: () => OAuth) => (): Mark => {
  if (oauth().member() !== undefined) throw new Failure('This account is a group. Sign in as yourself and pass asGroup to act as it.')
  return { person: true }
}
/** A group session: issued by the group's own checked host, which names the signed-in member as the one who approved. */
const delegated = (oauth: () => OAuth, member: Did, host: string) => (value: StoredSession): Mark => {
  if (oauth().member() !== member || origin(value.tokenSet.aud) !== host || origin(value.tokenSet.iss) !== host) {
    throw new Failure('The group session is not bound to this member at the group\'s own host. Nothing was kept.')
  }
  return { member, host }
}

const privateAddress = (ip: string) => {
  const v4 = /^(?:::ffff:)?(\d+)\.(\d+)\.\d+\.\d+$/i.exec(ip)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)
  }
  return /^(::1?$|f[cd]|fe[89ab]|ff)/i.test(ip) || !isIP(ip)
}
type Lookup = (host: string) => Promise<{ address: string }[]>
/**
 * Outbound policy for every server named by an identity, a handle or OAuth discovery: public HTTPS
 * on the default port, and a name that resolves only to public addresses. `manual`: redirects are
 * returned, never followed. The address is resolved again when connecting, so this narrows DNS
 * rebinding without closing it.
 */
export function egress(get: typeof fetch, lookup?: Lookup, manual = true): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input)
    if (originRefusal(url)) throw new Failure('Refused a non-public address.')
    const addresses = lookup ? await lookup(url.hostname).catch(() => []) : undefined
    if (addresses && (!addresses.length || addresses.some(a => privateAddress(a.address)))) throw new Failure('Refused a non-public address.')
    return get(input, manual ? { ...init, redirect: 'manual' } : init)
  }) as typeof fetch
}

/** The real environment: OS keychain, system browser, network. */
export function context(options: Partial<Ctx> & { terminal?: boolean } = {}): Ctx {
  // A caller's own fetch (tests) is still held to public HTTPS names, without DNS.
  const lookup: Lookup | undefined = options.fetch ? undefined : host => dnsLookup(host, { all: true })
  const get = egress(options.fetch ?? fetch, lookup)
  const actors = options.actors ?? new LocalActorResolver({
    handleResolver: new CompositeHandleResolver({ methods: { dns: new NodeDnsHandleResolver(), http: new WellKnownHandleResolver({ fetch: get }) } }),
    didDocumentResolver: new CompositeDidDocumentResolver({ methods: { plc: new PlcDidDocumentResolver(), web: new WebDidDocumentResolver({ fetch: get }) } }),
  })
  const authority = new NodeDnsLexiconAuthorityResolver()
  const schemas = new LexiconSchemaResolver({ didDocumentResolver: actors.didDocumentResolver, fetch: get })
  // Group calls are made by a library that is not handed a signal: bind them to the call in progress.
  const bound = ((input: string | URL | Request, init?: RequestInit) => {
    const signal = current.getStore()
    signal?.throwIfAborted()
    return get(input, { ...init, signal: signal && init?.signal ? AbortSignal.any([signal, init.signal]) : signal ?? init?.signal })
  }) as typeof fetch
  return {
    vault: Bun.secrets,
    fetch: get,
    actors,
    lexicons: { resolve: async (id, signal) => (await schemas.resolve(await authority.resolve(id, { signal }), id, { signal })).schema },
    // One identity resolver for everything. Service auth is minted per call and never kept.
    groups: createGroups({
      fetch: bound, serviceAuthTtlSeconds: 0,
      identity: { resolveDid: did => actors.didDocumentResolver.resolve(did as Did<'plc' | 'web'>) as never, resolveHandle: handle => actors.handleResolver.resolve(handle as never) },
    }),
    connect(sessions, scope, id): OAuth {
      let member: string | undefined
      // OAuth discovery and token requests obey the same outbound policy. atcute handles redirects itself.
      const policed = egress(options.fetch ?? fetch, lookup, false)
      const client = new OAuthClient({
        metadata: { redirect_uris: ['http://127.0.0.1/callback'], scope },
        actorResolver: actors, createSessionId: () => id,
        stores: { sessions, states: new MemoryStore<string, StoredState>({ maxSize: 1 }) },
        fetch: (async (input: string | URL | Request, init?: RequestInit) => {
          const response = await policed(input, init)
          const post = (init?.method ?? (input instanceof Request ? input.method : 'GET')) === 'POST'
          if (post && response.ok && response.headers.get('content-type')?.includes('json')) {
            // A group host names the approving member beside the group in its token response.
            const body = await response.clone().json().catch(() => null) as { access_token?: unknown; member?: unknown } | null
            if (body?.access_token) member = typeof body.member === 'string' ? body.member : undefined
          }
          return response
        }) as typeof fetch,
      })
      return {
        authorize: o => client.authorize(o), callback: (p, o) => client.callback(p, o), restore: (i, o) => client.restore(i, o),
        revoke: (i, o) => client.revoke(i, o), member: () => member, [Symbol.dispose]: () => client.dispose(),
      }
    },
    search: {
      provider: 'public.api.bsky.app',
      async find(q, signal) {
        const response = await get(`https://public.api.bsky.app/xrpc/app.bsky.actor.searchActorsTypeahead?limit=6&q=${encodeURIComponent(q)}`, { signal, credentials: 'omit' })
        return response.ok ? ((await result(response)).actors ?? []) : []
      },
    },
    async open(url, signal) {
      const opener = process.platform === 'darwin' ? 'open' : 'xdg-open'
      try {
        if (await Bun.spawn([opener, url], { stdout: 'ignore', stderr: 'ignore', signal }).exited === 0) return
      } catch { /* Missing opener, including synchronous ENOENT. */ }
      signal.throwIfAborted()
      // Never send the one-time key to MCP, SDK callers or redirected stderr.
      if (!options.terminal) throw new Failure('Cannot open a browser. Run atmo login in a terminal and approve the required permissions.')
      process.stderr.write(`Cannot open a browser. Open this URL yourself:\n${url}\n`)
    },
    ...options,
    ...(options.fetch && { fetch: get }),
  }
}

/** One locked unit of work on the keychain. The lock and the index are taken on first use and held until disposal. */
function unit(ctx: Ctx) {
  let db: Database | undefined
  let index: Index | undefined
  const clients = new DisposableStack()
  const chosen: Record<string, Promise<Did>> = {}
  const item = (name: string) => ctx.vault.get({ service: SERVICE, name })
  const u = {
    [Symbol.dispose]() { try { clients.dispose() } finally { db?.close() } },
    clients,
    item,
    async index() {
      if (index) return index
      db ??= await acquire(ctx.lockPath)
      const raw = await item(INDEX)
      index = raw ? JSON.parse(raw) as Index : { accounts: [], groups: {} }
      if ('search' in index) delete index.search // Drop the retired picker preference on the next save.
      // A session from the single-account version moves to a DID-keyed item, once. The old item
      // never stays behind: left there, it would come back as a login after a later logout.
      const legacy = await item(LEGACY)
      if (legacy === null) return index
      const sub = (() => { try { return stored(legacy).tokenSet.sub } catch { return undefined } })()
      if (isDid(sub) && !index.accounts.some(a => a.did === sub) && await item(personKey(sub)) === null) {
        // Listed first, then stored: an interrupted move never leaves a session the index does not name.
        index.accounts.push({ did: sub })
        index.active ??= sub
        await u.save()
        await ctx.vault.set({ service: SERVICE, name: personKey(sub), value: legacy })
        await ctx.vault.delete({ service: SERVICE, name: LEGACY })
      } else if (isDid(sub)) {
        // The account is already known here (signed in again, or signed out since): end the old session.
        using oauth = ctx.connect(plan(ctx.vault, LEGACY, sub, legacy, [], { narrowing: true }), [], LEGACY)
        await oauth.revoke(LEGACY, { signal: AbortSignal.timeout(30_000) }).catch(() => {})
        await ctx.vault.delete({ service: SERVICE, name: LEGACY })
      } else await ctx.vault.delete({ service: SERVICE, name: LEGACY })
      return index
    },
    async save() { await ctx.vault.set({ service: SERVICE, name: INDEX, value: JSON.stringify(index) }) },
    /**
     * The acting account as a DID. A handle is resolved and verified now, never matched against a
     * remembered name, so a handle that has moved to another account cannot select the old one.
     */
    async me(as?: string): Promise<Did> {
      // Resolved once per operation: a handle that changes hands mid-call cannot split one call across two accounts.
      return await (chosen[as ?? ''] ??= u.resolve(as))
    },
    async resolve(as?: string): Promise<Did> {
      let did: Did | undefined
      if (ctx.pinned && !ctx.pinned.length) throw new Failure('Run atmo login HANDLE|DID first.')
      if (as === undefined) did = ctx.pinned?.[0] ?? (await u.index()).active
      else if (isDid(as)) did = as
      else did = (await resolve(ctx.actors, as.replace(/^@/, ''), current.getStore() ?? AbortSignal.timeout(30_000))).did as Did
      if (!did) throw new Failure('Run atmo login HANDLE|DID first.')
      if (ctx.pinned && !ctx.pinned.includes(did)) throw new Failure('This process is pinned to another account.')
      return did
    },
  }
  return u
}
type Unit = ReturnType<typeof unit>

const wrap = (raw: Raw, scope: string, signal: AbortSignal): Session => ({
  did: raw.did, scope,
  async handle(pathname, init) {
    if (!pathname.startsWith('/xrpc/')) throw new Failure('Invalid request path.')
    signal.throwIfAborted()
    // atcute never applies this signal to a token request, so a refresh after a 401 still completes and is stored.
    const response = await raw.handle(pathname, { redirect: 'error', ...init, signal: AbortSignal.any([signal, AbortSignal.timeout(30_000), ...(init?.signal ? [init.signal] : [])]) })
    // A cancelled call never reports success, even when its request had already left.
    signal.throwIfAborted()
    return response
  },
})

const begin = (oauth: OAuth, did: Did) => async (_: string, redirectUri: string, signal: AbortSignal) => {
  const { url, stateId } = await oauth.authorize({ target: { type: 'account', identifier: did }, redirectUri, signal })
  return { url, stateId, finish: async (params: URLSearchParams) => (await oauth.callback(params, { expectedState: stateId, signal })).session }
}

/** Refuses an account whose server is a group host: a group is never signed in as a person. */
async function notGroup(ctx: Ctx, did: Did, signal: AbortSignal) {
  const { pds } = await resolve(ctx.actors, did, signal)
  if (await ctx.groups.checkHost(pds) === 'host') throw new Failure('This account is a group. Sign in as yourself and pass asGroup to act as it.')
}

/** The store and client for a person's own slot, and how an existing session is brought back. */
function personSession(ctx: Ctx, u: Unit, did: Did, raw: string | null, grants: string[]) {
  const name = personKey(did)
  const store = plan(ctx.vault, name, did, raw, grants, {
    verify: personal(() => oauth),
    // The account is remembered before its session is written.
    async listed() {
      const index = await u.index()
      if (!index.accounts.some(a => a.did === did)) { index.accounts.push({ did }); index.active ??= did; await u.save() }
    },
  })
  const oauth: OAuth = u.clients.use(ctx.connect(store, grants.slice(1), name))
  return {
    store, oauth,
    // Refresh tokens are single-use: never let a cancelled request interrupt a rotation. A session
    // stored before sessions were verified is refreshed first, so its issuer is checked before use.
    restore: () => oauth.restore(name, { signal: AbortSignal.timeout(30_000), ...(!store.current()?.atp && { refresh: true }) }),
  }
}

/**
 * A session for `actor`, or for `group` as approved by `actor`, holding `needed`. Opens browser
 * consent only for permissions that are missing, and asks for all of them at once. The OAuth
 * client lives as long as the unit, so the session stays usable until the operation ends.
 */
async function authorize(ctx: Ctx, u: Unit, actor: Did, group: string | undefined, needed: string[], signal: AbortSignal, login: boolean) {
  const index = await u.index()
  const person = await u.item(personKey(actor))
  if (group === undefined) {
    if (!person && !login) throw new Failure('Run atmo login HANDLE|DID first.')
    const have = person ? stored(person).tokenSet.scope.split(' ') : []
    const missing = needed.filter(n => !covers(have, n, actor))
    const { store, oauth, restore } = personSession(ctx, u, actor, person, unique(['atproto', ...have, ...missing]))
    let session: Raw
    if (!person || missing.length) {
      signal.throwIfAborted()
      if (!person) await notGroup(ctx, actor, signal)
      session = await browser(ctx, signal, { actor, begin: begin(oauth, actor) })
    } else session = await restore()
    if (session.did !== actor) throw new Failure('Account mismatch.')
    return wrap(session, store.current()!.tokenSet.scope, signal)
  }

  // Acting as a group. Everything is checked here, whoever asked: the member is signed in on this
  // machine, the account is a group at a checked group host, the session was issued by that host,
  // and the host says this member approved it.
  if (!person) throw new Failure('Run atmo login HANDLE|DID first: a group session is approved by a signed-in member.')
  const g = await verifyGroup(ctx, group)
  if (g.did === actor) throw new Failure('An account cannot act as itself as a group.')
  const name = groupKey(actor, g.did)
  const raw = await u.item(name)
  const have = raw ? stored(raw).tokenSet.scope.split(' ') : []
  const asked = index.groups[name]?.asked ?? []
  const missing = needed.filter(n => !covers(have, n, g.did))
  // Already asked for and withheld: asking again changes nothing, so the host answers the call itself.
  const withheld = !!raw && missing.every(m => covers(asked, m, g.did))
  // A group host shows one row per space, so grants for one space are folded into one scope. A fold
  // that would grant more than was asked is refused: then only this call's permissions are requested.
  const folded = fold([...asked, ...needed], g.did) ?? fold(needed, g.did)
  if (!folded) throw new Failure('These permissions for one space cannot be requested together without granting more. Split the call by collection or action.')
  // Every token for this slot, now and on any later rotation, is checked before it is stored.
  const consent = !raw || (missing.length > 0 && !withheld)
  const store = plan(ctx.vault, name, g.did, raw, ['atproto', ...folded], {
    narrowing: true, verify: delegated(() => oauth, actor, g.origin),
    // The index names the slot before a token is written to it, so logout always finds and revokes
    // it, even when the call is cancelled or fails right after. What was asked is recorded only once
    // the grant is stored, so an approval that never completed is not later taken for one withheld.
    async listed() { if (!index.groups[name]) { index.groups[name] = { asked }; await u.save() } },
    async kept() { if (consent) { index.groups[name] = { asked: folded }; await u.save() } },
  })
  const oauth: OAuth = u.clients.use(ctx.connect(store, folded, name))
  const mark = store.current()?.atp
  if (raw && !(mark && 'member' in mark && mark.member === actor && mark.host === g.origin)) {
    // Stored without proof of who approved it, or for another host: never used.
    await oauth.revoke(name, { signal: AbortSignal.timeout(30_000) }).catch(() => {})
    delete index.groups[name]
    await u.save()
    throw new Failure('The stored group session was not verified for this member and was removed. Run the call again to approve it.')
  }
  let session: Raw
  if (consent) {
    signal.throwIfAborted()
    session = await browser(ctx, signal, { actor: g.did, begin: begin(oauth, g.did) })
  } else {
    session = await oauth.restore(name, { signal: AbortSignal.timeout(30_000) })
  }
  const issued = store.current()
  if (session.did !== g.did || !issued) throw new Failure('Account mismatch.')
  return wrap(session, issued.tokenSet.scope, signal)
}

export interface Options {
  /** Handle or DID of the account to act as. Default: the pinned account, then `atmo use`. */
  as?: string
  signal?: AbortSignal
  /** CLI and SDK: generic XRPC may target the account's own server. */
  direct?: boolean
  /** A person is at the terminal: an operation may sign an account in. */
  interactive?: boolean
}

/** What a call needs, for a known acting account. Takes no lock and reads no credential. */
export async function needs(ctx: Ctx, tool: string, args: unknown, me: Did, direct = true): Promise<{ as?: Did; scopes: string[] }> {
  const signal = AbortSignal.timeout(30_000)
  const call = await current.run(signal, () => prepare(tool, args, { ctx, signal, direct, me: async () => me }))
  return { as: call.as, scopes: call.scopes ?? [] }
}

/** Runs one tool. The keychain lock and the OAuth client are held until the call has settled. */
export async function execute(ctx: Ctx, tool: string, args: unknown, options: Options = {}) {
  const signal = options.signal ?? AbortSignal.timeout(300_000)
  signal.throwIfAborted()
  using u = unit(ctx)
  const env: Env = { ctx, signal, direct: options.direct ?? false, me: () => u.me(options.as) }
  return await current.run(signal, async () => {
    const call: Plan = await prepare(tool, args, env)
    const limit = () => AbortSignal.any([signal, AbortSignal.timeout(30_000)])
    signal.throwIfAborted()
    if (call.scopes === undefined) return await call.run(undefined, limit())
    const session = await authorize(ctx, u, await env.me(), call.as, call.scopes, signal, options.interactive ?? false)
    signal.throwIfAborted()
    return await call.run(session, limit())
  })
}

/** Runs `fn` with one account's session holding `scopes`, under the keychain lock until `fn` settles. */
export async function withSession<T>(ctx: Ctx, options: Options & { scopes: string[]; group?: string }, fn: (session: Session) => Promise<T>) {
  const signal = options.signal ?? AbortSignal.timeout(300_000)
  signal.throwIfAborted()
  using u = unit(ctx)
  return await current.run(signal, async () => {
    const session = await authorize(ctx, u, await u.me(options.as), options.group, options.scopes, signal, options.interactive ?? false)
    signal.throwIfAborted()
    return await fn(session)
  })
}

/** The verified DID of a signed-in account, for pinning a script or a server to it. */
export async function identity(ctx: Ctx, as?: string, signedIn = true) {
  using u = unit(ctx)
  const did = await u.me(as)
  await u.index()
  if (signedIn && await u.item(personKey(did)) === null) throw new Failure('Run atmo login HANDLE|DID first.')
  return did
}

export async function accounts(ctx: Ctx) {
  using u = unit(ctx)
  const index = await u.index()
  return await Promise.all(index.accounts.map(async a => ({
    ...a, active: a.did === index.active, signedIn: await u.item(personKey(a.did)) !== null,
    groups: groupsOf(index, a.did).map(k => k.slice(`group:${a.did}:`.length)),
  })))
}

export async function use(ctx: Ctx, id: string) {
  using u = unit(ctx)
  const did = await u.me(id)
  const index = await u.index()
  if (await u.item(personKey(did)) === null) throw new Failure('Run atmo login HANDLE|DID first.')
  index.active = did
  await u.save()
  return did
}

/** What an account's session, and each group session it approved, has been granted. */
export async function permissions(ctx: Ctx, as?: string) {
  using u = unit(ctx)
  const did = await u.me(as)
  const index = await u.index()
  const scope = async (name: string) => { const raw = await u.item(name); return raw ? stored(raw).tokenSet.scope.split(' ') : [] }
  const groups: Record<string, string[]> = {}
  for (const k of groupsOf(index, did)) groups[k.slice(`group:${did}:`.length)] = await scope(k)
  return { did, scope: await scope(personKey(did)), groups }
}

/**
 * Signs in with every permission in `scopes` at once (a function works them out for the account
 * chosen). With no `id`, the browser shows the remembered accounts and takes a handle or DID.
 * Existing grants are kept.
 */
export async function login(ctx: Ctx, id?: string, scopes: string[] | ((did: Did) => Promise<string[]>) = [], signal = AbortSignal.timeout(300_000)) {
  signal.throwIfAborted()
  using u = unit(ctx)
  const index = await u.index()
  return await current.run(signal, async () => {
    // LocalActorResolver collapses transient handle failures and confirmed mismatches into
    // handle.invalid. Keep a cached label only if the DID still claims it and the lookup failed.
    const identify = async (actor: string, s: AbortSignal) => {
      const cached = index.accounts.find(a => a.did === actor)?.handle
      let fallback: string | undefined
      const actors = cached && ctx.actors instanceof LocalActorResolver ? new LocalActorResolver({
        didDocumentResolver: ctx.actors.didDocumentResolver,
        handleResolver: { async resolve(handle, options) {
          try { return await ctx.actors.handleResolver.resolve(handle, options) }
          catch (e) {
            if (handle === cached && (!(e instanceof HandleResolutionError) || e instanceof FailedHandleResolutionError)) fallback = cached
            throw e
          }
        } },
      }) : ctx.actors
      const found = await resolve(actors, actor, s)
      return { found, label: found.handle ?? fallback }
    }
    const start = async (actor: string, redirectUri: string, s: AbortSignal) => {
      const { found, label } = await identify(actor.replace(/^@/, ''), s)
      const did = found.did as Did
      if (ctx.pinned && !ctx.pinned.includes(did)) throw new Failure('This process is pinned to another account.')
      const name = personKey(did)
      const raw = await u.item(name)
      const have = raw ? stored(raw).tokenSet.scope.split(' ') : []
      const wanted = typeof scopes === 'function' ? await scopes(did) : scopes
      const unknown = wanted.find(w => unknownSet(w))
      if (unknown) throw new Failure(`Unknown permission set: ${unknown}. Ask for its individual permissions instead.`)
      const grants = unique(['atproto', ...have, ...wanted.filter(n => !covers(have, n, did))])
      if (!raw) await notGroup(ctx, did, s)
      const { oauth, restore } = personSession(ctx, u, did, raw, grants)
      const finish = async (session: Raw) => {
        if (session.did !== did) throw new Failure('Account mismatch.')
        const shown = await profile(ctx, found, AbortSignal.timeout(5000))
        const cached = index.accounts.find(a => a.did === did)
        index.accounts = [...index.accounts.filter(a => a.did !== did), { ...cached, did, handle: label, ...shown }]
        index.active = did
        await u.save()
        return did
      }
      // Nothing new to approve and the session still works: no browser round trip.
      if (raw && grants.length === have.length) {
        const live = await restore().catch(() => undefined)
        if (live) return { done: await finish(live) }
      }
      const pending = await begin(oauth, did)(actor, redirectUri, s)
      return { ...pending, finish: async (params: URLSearchParams) => finish(await pending.finish(params)) }
    }
    // Legacy sessions may have only a DID. Refresh the picker, not the index or any session.
    const refresh = async (a: Account, s: AbortSignal) => {
      const { found, label } = await identify(a.did, s)
      if (found.did !== a.did) throw new Failure('Account mismatch.')
      return { ...a, handle: label, ...await profile(ctx, found, s) }
    }
    const picture = (a: Account, s: AbortSignal) => pictureOf(ctx, a.did, a.avatar!, s)
    return await browser(ctx, signal, id ? { actor: id, begin: start } : { accounts: index.accounts, begin: start, picture, refresh, search: ctx.search })
  })
}

/**
 * Revokes an account's session and every group session it approved. `forget` also drops it from
 * the picker. With `group`: only the session as that group.
 */
export async function logout(ctx: Ctx, as?: string, forget = false, group?: string) {
  if (group !== undefined && forget) throw new Failure('--forget removes an account. It cannot be combined with --group.')
  using u = unit(ctx)
  const did = await u.me(as)
  const index = await u.index()
  const only = group === undefined ? undefined
    : groupKey(did, isDid(group) ? group : (await resolve(ctx.actors, group.replace(/^@/, ''), AbortSignal.timeout(30_000))).did)
  for (const name of only ? [only] : [personKey(did), ...groupsOf(index, did)]) {
    const raw = await u.item(name)
    const sub = name === personKey(did) ? did : name.slice(`group:${did}:`.length)
    // Deleted locally first, then revoked at the server on a best-effort basis.
    using oauth = ctx.connect(plan(ctx.vault, name, sub, raw, [], { narrowing: true }), [], name)
    if (raw) await oauth.revoke(name, { signal: AbortSignal.timeout(30_000) })
    delete index.groups[name]
  }
  if (!only && index.active === did) delete index.active
  if (forget) index.accounts = index.accounts.filter(a => a.did !== did)
  await u.save()
  return did
}
