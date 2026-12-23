// The SDK: one small typed surface over the same tools the CLI and MCP server use.
import { Client, type FetchHandler } from '@atcute/client'
import { isActorIdentifier, isNsid, type AtprotoAudience, type Did } from '@atcute/lexicons/syntax'
import { parseSpaceUri } from '@atmo-dev/groups/ids'
import { accounts, context, execute, identity, login, logout, needs, permissions, use, withSession } from './auth'
import { Failure, describe, type Ctx } from './core'
import { rpcScope } from './scopes'
import { methodPolicy, type ToolArgs, type ToolName } from './tools'

export { Failure, describe } from './core'
export type { Account, Session } from './core'
export { facets, lexicons, publicBlob, resolve, validate } from './helpers'
export { covers, hostScope, rpcScope, spaceScope } from './scopes'
export type { ToolArgs, ToolName } from './tools'
export { scope } from '@atcute/oauth-node-client'
export * as TID from '@atcute/tid'
export { blobCid, recordCid } from '@atmo-dev/groups/space'

export interface AtmoOptions {
  /** Pin every call to this account (handle or DID). Default: the account chosen with `atmo use` when the first call runs. */
  as?: string
  /** Allow tools that end a membership or take access away. Deletes stay disabled. */
  destructive?: boolean
  /** Let a call open the browser to sign in the pinned account when it has no session yet. Default true. */
  interactive?: boolean
}
type Call = { signal?: AbortSignal }
type Page = { cursor?: string }

// All SDK instances share the same keychain. Queue individual operations, never a whole
// iterator or batch that calls back into the queue. A rejection must not poison later calls.
let tail = Promise.resolve()
function serial<T>(work: () => Promise<T>) {
  const task = tail.then(work)
  tail = task.then(() => {}, () => {})
  return task
}

/** `internal` is for tests: it replaces the keychain, network and browser. */
export function createAtmo(options: AtmoOptions = {}, internal: Partial<Ctx> = {}) {
  const base = context({ ...internal, destructive: options.destructive === true })
  const interactive = options.interactive !== false
  // The identity is resolved and verified once, then every call is pinned to that DID: a changed
  // default or a handle that moved cannot redirect a later batch to another account.
  let pinned: Promise<{ did: Did; ctx: Ctx }> | undefined
  // A named account may still have to sign in (when interactive). The default must already be signed in.
  const who = () => pinned ??= identity(base, options.as, options.as === undefined || !interactive).then(did => ({ did, ctx: { ...base, pinned: [did] } }), e => { pinned = undefined; throw e })
  const run = (tool: string, args: unknown, signal?: AbortSignal) => serial(async () => {
    signal?.throwIfAborted()
    const found = await who().catch((e: unknown) => e)
    // With no account, only tools that use none can run: an empty pin refuses every identity.
    if (!(typeof found === 'object' && found !== null && 'did' in found)) return execute({ ...base, pinned: [] }, tool, args, { direct: true, signal }).catch(e => { throw e instanceof Failure && /^Run atmo login/.test(e.message) ? found : e })
    const { did, ctx } = found as { did: Did; ctx: Ctx }
    return execute(ctx, tool, args, { as: did, direct: true, interactive, signal })
  })

  /** Runs one tool. Missing permissions open browser consent once, for everything the call needs. */
  const call = <K extends ToolName>(tool: K, args: ToolArgs<K>, opts: Call = {}): Promise<any> => run(tool, args, opts.signal)

  return {
    call,
    /** `atmo.tool.create_record({ ... })`: every tool as a method. */
    tool: new Proxy({}, { get: (_, name: string) => (args: unknown, opts: Call = {}) => run(name, args, opts.signal) }) as {
      [K in ToolName]: (args: ToolArgs<K>, opts?: Call) => Promise<any>
    },
    /** The DID every call acts as. */
    did: () => serial(async () => (await who()).did),
    /** The exact permissions a call needs, without running it. */
    scopes: <K extends ToolName>(tool: K, args: ToolArgs<K>) => serial(async () => {
      const { did, ctx } = await who()
      return needs(ctx, tool, args, did)
    }),
    /** Approves, in one consent per account, everything these calls need. Run it before a batch. */
    authorize: (calls: { [K in ToolName]: [tool: K, args: ToolArgs<K>] }[ToolName][], opts: Call = {}) => serial(async () => {
      opts.signal?.throwIfAborted()
      const { did, ctx } = await who()
      const needed = new Map<Did | undefined, string[]>()
      for (const [tool, args] of calls) {
        const { as, scopes } = await needs(ctx, tool, args, did)
        needed.set(as, [...(needed.get(as) ?? []), ...scopes])
      }
      for (const [group, scopes] of needed) await withSession(ctx, { as: did, interactive, signal: opts.signal, scopes, group }, async () => {})
    }),
    /** Every page of a paginated tool, one item at a time. */
    async *paginate<K extends ToolName>(tool: K, args: ToolArgs<K> & Page, opts: Call & { max?: number } = {}): AsyncGenerator<any> {
      let cursor = args.cursor, seen = 0
      const cursors = new Set<string>()
      do {
        const page = await call(tool, { ...args, cursor } as ToolArgs<K>, opts)
        const items = Object.values(page).find(Array.isArray) as unknown[] | undefined
        for (const item of items ?? []) { if (seen++ >= (opts.max ?? Infinity)) return; yield item }
        // An empty page with a cursor is not the end. Only a missing or repeated cursor is.
        if (typeof page.cursor !== 'string' || !page.cursor || cursors.has(page.cursor)) return
        cursors.add(cursor = page.cursor)
      } while (cursor)
    },
    /**
     * Creates many records in atomic batches of up to 200: publicly when `space` is left out, in
     * that space when it is given. A `space` or `asGroup` that is present but not valid is an
     * error, never a public write. Stops at the first failed batch: `written` counts records in
     * batches the server acknowledged, and `uncertain` those of the failed batch, which may or may
     * not have been written. Check before resuming.
     */
    async createMany(target: { collection: string; space?: string; asGroup?: string }, records: Record<string, unknown>[], opts: Call & { batch?: number } = {}) {
      const extra = Object.keys(target).filter(k => !['collection', 'space', 'asGroup'].includes(k))
      if (extra.length) throw new Failure(`Unknown target field: ${extra.join(', ')}.`)
      // Only `undefined` means absent. Anything else present must be valid: '' or null never means public.
      const inSpace = target.space !== undefined
      if (inSpace && (typeof target.space !== 'string' || !parseSpaceUri(target.space))) throw new Failure('Invalid space. Nothing was written.')
      if (target.asGroup !== undefined && (typeof target.asGroup !== 'string' || !isActorIdentifier(target.asGroup.replace(/^@/, '')))) throw new Failure('Invalid asGroup. Nothing was written.')
      if (!isNsid(target.collection)) throw new Failure('Invalid collection. Nothing was written.')
      const size = opts.batch ?? 200
      if (!Number.isInteger(size) || size < 1 || size > 200) throw new Failure('batch is a whole number from 1 to 200.')
      const results: unknown[] = []
      let written = 0
      for (let i = 0; i < records.length; i += size) {
        const values = records.slice(i, i + size)
        const acting = target.asGroup === undefined ? {} : { asGroup: target.asGroup }
        try {
          const out = inSpace
            ? await call('space_apply_writes', { space: target.space!, ...acting, writes: values.map(value => ({ $type: 'com.atproto.space.applyWrites#create' as const, collection: target.collection, value })) }, opts)
            : await call('apply_writes', { ...acting, writes: values.map(value => ({ $type: 'com.atproto.repo.applyWrites#create' as const, collection: target.collection, value })) }, opts)
          // A 2xx answer acknowledges the whole atomic batch. `results` is optional in the lexicons.
          written += values.length
          if (Array.isArray(out?.results)) results.push(...out.results)
        } catch (cause) {
          throw Object.assign(new Failure(`Stopped: ${written} of ${records.length} records written, the next ${values.length} uncertain. ${describe(cause)}`), { written, uncertain: values.length, results, cause })
        }
      }
      return { written, results }
    },
    /**
     * A typed atcute `Client` for methods of other services that no tool covers. With `proxy`, each
     * call asks for that one method at that one service. Without, it targets the account's own
     * server with only `scopes`. Deletes, credential methods and the repository, space and group
     * methods the tools own are refused in every mode.
     */
    client(target: { proxy?: `${Did}#${string}`; scopes?: string[]; signal?: AbortSignal } = {}) {
      if (target.proxy !== undefined && (!/^did:(web|plc):[^#]+#[\w.-]+$/.test(target.proxy) || /#atproto_pds$/i.test(target.proxy))) throw new Failure('Invalid proxy service.')
      const handler: FetchHandler = (pathname, init) => serial(async () => {
        const method = /^\/xrpc\/([^?]+)/.exec(pathname)?.[1] ?? ''
        if (!isNsid(method) || methodPolicy(method) !== 'ok') throw new Failure('Method blocked. Deletes are disabled; repository, space and group methods have dedicated tools.')
        const { did, ctx } = await who()
        const scopes = [...(target.scopes ?? []), ...(target.proxy ? [rpcScope(method, target.proxy)] : [])]
        const signal = target.signal && init.signal ? AbortSignal.any([target.signal, init.signal]) : target.signal ?? init.signal ?? undefined
        return withSession(ctx, { as: did, interactive, signal, scopes }, s => s.handle(pathname, init))
      })
      return new Client({ handler, proxy: (target.proxy ?? null) as AtprotoAudience | null })
    },
    /** Signs in. Without a handle, the browser offers the remembered accounts and takes a handle or DID. */
    login: (id?: string, scopes?: string[], signal?: AbortSignal) => serial(() => login(base, id, scopes, signal)),
    /** Revokes the pinned account's sessions, or with `group` only its session as that group. */
    logout: (forget = false, group?: string) => serial(async () => logout(base, (await who()).did, forget, group)),
    accounts: () => serial(() => accounts(base)),
    use: (id: string) => serial(() => use(base, id)),
    permissions: () => serial(async () => permissions(base, (await who()).did)),
  }
}
export type Atmo = ReturnType<typeof createAtmo>
