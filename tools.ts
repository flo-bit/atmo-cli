// Every tool: its input, the exact permissions it needs, and how it runs. Shared by the SDK, CLI and MCP server.
import { isActorIdentifier, isDid, type Did } from '@atcute/lexicons/syntax'
import { scope } from '@atcute/oauth-node-client'
import {
  CANCEL_JOIN_REQUEST, CONFIRMATION_COLLECTION, CONFIRMED_GROUPS_SCOPE, CREATE_GROUP, DECLINE_INVITE, DENY_JOIN_REQUEST,
  GET_ACTOR_GROUPS, GET_ACTOR_INVITES, GET_GROUP, GET_SPACE_BLOB, GET_VIEWER, JOIN_POLICIES, LEAVE_GROUP, LIST_INVITES,
  LIST_JOIN_REQUESTS, LIST_MEMBERS, LIST_SPACE_RECORDS, REDEEM_INVITE_CODE, REQUEST_JOIN, type GroupAt, type GroupHostInfo,
} from '@atmo-dev/groups'
import { parseSpaceUri } from '@atmo-dev/groups/ids'
import { blobCid } from '@atmo-dev/groups/space'
import { z } from 'zod'
import {
  Failure, actor, bytes, cid, cursor, def, did, limit, maxBytes, need, nsid, path, record, result, rkey, space, xrpc,
  type Def, type Env, type Session,
} from './core'
import { helperTools, publicRead, verified, verifyGroup } from './helpers'
import { hostScope, rpcScope, spaceScope } from './scopes'

const groupName = z.string().refine(v => isActorIdentifier(v.replace(/^@/, '')), 'a group handle or DID')
/** The group a person looks at or takes part in. The caller acts as themselves. */
const group = groupName.describe('The group, by handle or DID. You act as yourself.')
/** The group to act as. Never implied by a space or any other argument. */
const actAs = groupName.describe('Act AS this group (handle or DID), with a session you approve at its group host and limited to your roles there.')
const asGroup = actAs.optional().describe('Act AS this group instead of as yourself. Omit to act as yourself. This does not choose which space or group is written to.')
const origin = z.string().max(253).describe('Group host: an origin or domain, for example groups.example.')
const scalar = z.union([z.string(), z.number(), z.boolean()])
const params = z.record(z.string(), z.union([scalar, z.array(scalar)])).optional()
const service = z.string().regex(/^did:(web|plc):[^#]+#[\w.-]+$/).refine(s => isDid(s.split('#')[0]))
const write = (ns: 'repo' | 'space') => z.discriminatedUnion('$type', [
  z.strictObject({ $type: z.literal(`com.atproto.${ns}.applyWrites#create`), collection: nsid, rkey: rkey.optional(), value: record }),
  z.strictObject({ $type: z.literal(`com.atproto.${ns}.applyWrites#update`), collection: nsid, rkey, value: record }),
])
const writes = (ns: 'repo' | 'space') => z.array(write(ns)).min(1).max(200)
const mime = z.string().regex(/^[a-z0-9][a-z0-9.+-]*\/[a-z0-9][a-z0-9.+-]*$/)
const typed = <T extends { collection: string; value: Record<string, unknown> }>(w: T) => ({ ...w, value: { ...w.value, $type: w.collection } })

const blockedNamespace = /^(com\.atproto\.(repo|server|identity|admin|temp|sync|moderation|space|memberspace|managedspace|personalspace)\.|tools\.ozone\.|org\.atgrp\.)|(^|\.)(chats?|spaces?|groups?|identity|repo|temp)\./i
const sensitiveMethod = /admin|account|credential|password|token|session|secret|auth(?!or)|authoriz|invitecode|apikey|privatekey|signingkey|jwt/i
const destroys = new Set(['delete', 'remove', 'clear', 'destroy', 'purge', 'erase', 'deactivate', 'revoke', 'takedown'])

/**
 * One policy for every path that takes a method name from the caller (generic XRPC tools and the
 * SDK client). It goes by names, so it is a guard, not a guarantee: a third-party method that
 * destroys data under another name passes. `never`: record and space deletes, batches that could hide one, credential and
 * account methods. `tools`: repository, space and group methods, which only the dedicated tools
 * send, because those derive permissions, pin the repository and gate destructive changes.
 */
export function methodPolicy(method: string): 'never' | 'tools' | 'ok' {
  const name = method.slice(method.lastIndexOf('.') + 1)
  // By the words of the method's name: `bulkDelete` and `hardDeletePost` count, `getDeletedPosts` does not.
  const words = name.split(/(?=[A-Z])/).map(w => w.toLowerCase())
  if (words.some(w => destroys.has(w)) || words[0] === 'import' || name === 'applyWrites' || sensitiveMethod.test(method)) return 'never'
  return blockedNamespace.test(method) ? 'tools' : 'ok'
}
/** Collections that decide membership and access. Only the group tools write them. */
const reserved = (collection: string) => /^(org\.atgrp\.|com\.atproto\.(space|memberspace|managedspace|personalspace)\.)/.test(collection)
const writable = (collections: string[]) => {
  if (collections.some(reserved)) throw new Failure('Group and space control records are written only by the group_* and space member tools.')
}

// ---- acting account, groups and hosts ----

/** A group a person looks at: verified handle, checked host. Never an ordinary account. */
const locate = (env: Env, name: string) => verifyGroup(env.ctx, name)
async function hostOf({ ctx }: Env, value: string): Promise<GroupHostInfo> {
  const url = /^https?:\/\//.test(value) ? value : `https://${value}`
  if (!URL.canParse(url)) throw new Failure('Invalid group host.')
  return ctx.groups.hostInfo(new URL(url).origin)
}
/** Who a tool acts as: the caller, or a group named explicitly. Only an omitted name means the caller. */
async function acting(env: Env, name?: string) {
  if (name === undefined) return { self: await env.me(), as: undefined, at: undefined }
  await env.me() // a signed-in, allowed member must be the one approving
  const g = await locate(env, name)
  return { self: g.did, as: g.did, at: g }
}
const person = (env: Env, session?: Session) => {
  const s = need(session)
  return env.ctx.groups.person({ did: s.did, scope: s.scope, handle: (p, i) => s.handle(p, i) })
}
const groupClient = (env: Env, session: Session | undefined, at: GroupAt) => {
  const s = need(session)
  return env.ctx.groups.group({ did: s.did, handle: (p, i) => s.handle(p, i) }, { origin: at.origin })
}
/** A tool that calls a group host as the signed-in person, with service auth for exactly these methods. */
async function atHost(env: Env, name: string, methods: string[], extra: (g: GroupAt, me: Did) => string[] = () => []) {
  const g = await locate(env, name)
  return { g, scopes: [...methods.map(m => hostScope(m, g.hostDid)), ...extra(g, await env.me())] }
}
const ref = (uri: string) => parseSpaceUri(uri)!
const SELF = { key: 'self' }
const members = (g: string) => ({ ...SELF, type: 'org.atgrp.members', authority: g })
const meta = (g: string) => ({ ...SELF, type: 'org.atgrp.meta', authority: g })

// ---- public repository and generic XRPC (Part 1) ----

const repoRead = (name: 'get_record' | 'list_records', method: string) => (a: { repo?: string } & Record<string, unknown>, env: Env) => {
  if (a.repo !== undefined) {
    const call = { name, url: path(method, a), publicRepo: a.repo, localLookup: false }
    return { run: (_: unknown, signal: AbortSignal) => publicRead(call, signal, env.ctx.actors, env.ctx.fetch) }
  }
  return { scopes: [], run: async (s: Session | undefined) => result(await need(s).handle(path(method, { ...a, repo: need(s).did }))) }
}
const repoGrant = (collection: string, action: 'create' | 'update') => scope.repo({ collection: [collection as never], action: [action] })

const hint = (tool: string) => (e: unknown) => { throw e instanceof Failure ? new Failure(`${e.message} ${tool} only replaces an existing record.`) : e }
const first = (data: { results?: object[]; commit?: unknown }) => data.results?.[0] ? { ...data.results[0], ...(data.commit ? { commit: data.commit } : {}) } : data

async function repoWrites(env: Env, a: { asGroup?: string }, batch: z.output<ReturnType<typeof writes>>) {
  writable(batch.map(w => w.collection))
  const { as } = await acting(env, a.asGroup)
  return {
    as, scopes: batch.map(w => repoGrant(w.collection, w.$type.endsWith('#create') ? 'create' : 'update')),
    run: async (s: Session | undefined) => result(await need(s).handle('/xrpc/com.atproto.repo.applyWrites', json({ repo: need(s).did, writes: batch.map(typed) }))),
  }
}
const json = (body: unknown): RequestInit => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })

const query = z.strictObject({ nsid, service: service.optional(), params })
const procedure = query.extend({ service, input: record.optional() })
const generic = (name: 'xrpc_query' | 'xrpc_procedure') => (a: z.output<typeof query> & { input?: Record<string, unknown> }, env: Env) => {
  const lookup = /^com\.atproto\.identity\.resolve(Handle|Did|Identity)$/.test(a.nsid) && name === 'xrpc_query'
  if (!lookup && methodPolicy(a.nsid) !== 'ok') throw new Failure('Method blocked. Deletes are disabled; repository, space and group methods have dedicated tools.')
  const headers = new Headers()
  const scopes: string[] = []
  const url = path(a.nsid, a.params)
  if (a.service) {
    if (/#atproto_pds$/i.test(a.service)) throw new Failure('PDS proxy blocked.')
    scopes.push(rpcScope(a.nsid, a.service))
    headers.set('atproto-proxy', a.service)
  } else if (lookup) {
    return { run: (_: unknown, signal: AbortSignal) => publicRead({ name, url, localLookup: true }, signal, env.ctx.actors, env.ctx.fetch) }
  } else if (!env.direct) throw new Failure('Explicit service required.')
  const body = name === 'xrpc_procedure' ? JSON.stringify(a.input ?? {}) : undefined
  if (body) headers.set('content-type', 'application/json')
  return { scopes, run: async (s: Session | undefined) => result(await need(s).handle(url, { method: body ? 'POST' : 'GET', headers, body }), true) }
}

const repoTools = {
  get_record: def({
    description: 'Read one record. Your own repository by default; with `repo` (handle or DID), another account\'s public record, fetched without credentials.',
    kind: 'read', schema: z.strictObject({ collection: nsid, rkey, repo: actor.optional(), cid: z.string().optional() }),
    plan: repoRead('get_record', 'com.atproto.repo.getRecord'),
  }),
  list_records: def({
    description: 'List a page of records in one collection. Pass the returned `cursor` for the next page.',
    kind: 'read', schema: z.strictObject({ collection: nsid, repo: actor.optional(), limit, cursor, reverse: z.boolean().optional() }),
    plan: repoRead('list_records', 'com.atproto.repo.listRecords'),
  }),
  create_record: def({
    description: 'Create a public record. `$type` is set from the collection.',
    kind: 'write', schema: z.strictObject({ collection: nsid, record, rkey: rkey.optional(), asGroup }),
    plan: async (a, env) => {
      writable([a.collection])
      const { as } = await acting(env, a.asGroup)
      const { asGroup: _, ...input } = a
      return {
        as, scopes: [repoGrant(a.collection, 'create')],
        run: async s => result(await need(s).handle('/xrpc/com.atproto.repo.createRecord', json({ ...input, repo: need(s).did, record: { ...a.record, $type: a.collection } }))),
      }
    },
  }),
  put_record: def({
    description: 'Replace an existing public record. Never creates: use create_record for a new one.',
    kind: 'write', schema: z.strictObject({ collection: nsid, record, rkey, asGroup }),
    // putRecord upserts and needs create too. A single batch update cannot create.
    plan: async (a, env) => {
      const call = await repoWrites(env, a, [{ $type: 'com.atproto.repo.applyWrites#update', collection: a.collection, rkey: a.rkey, value: a.record }])
      return { ...call, run: s => call.run(s).then(first, hint('put_record')) }
    },
  }),
  apply_writes: def({
    description: 'Apply up to 200 creates and updates atomically. Deletes are disabled.',
    kind: 'write', schema: z.strictObject({ writes: writes('repo'), asGroup }),
    plan: (a, env) => repoWrites(env, a, a.writes),
  }),
  upload_blob: def({
    description: 'Upload a blob (base64, up to 5 MiB) and get a reference to put in a record. A blob cited only from a record in a space stays private to that space. With asGroup: a group host grants uploads only together with a write permission, so approve the record write that will cite the blob first (or both at once with the SDK authorize()).',
    kind: 'write', schema: z.strictObject({ mimeType: mime, data: z.base64().max(6990508), asGroup }),
    plan: async (a, env) => {
      const body = Buffer.from(a.data, 'base64')
      if (body.byteLength > 5 * 1024 ** 2) throw new Failure('Blob exceeds 5 MiB.')
      const { as } = await acting(env, a.asGroup)
      return {
        // Positional form: in a query string the `+` of image/svg+xml would read as a space.
        as, scopes: [`blob:${a.mimeType}`],
        run: async s => {
          const out = await result(await need(s).handle('/xrpc/com.atproto.repo.uploadBlob', { method: 'POST', headers: { 'content-type': a.mimeType }, body }))
          if (out.blob?.ref?.$link !== await blobCid(body)) throw new Failure('Uploaded blob does not match its CID.')
          return out
        },
      }
    },
  }),
  xrpc_query: def({
    description: 'Call a query on another service, named as `did#service`. One approval covers one method at one service.',
    kind: 'read', schema: query, plan: generic('xrpc_query'),
  }),
  xrpc_procedure: def({
    description: 'Call a procedure on another service, named as `did#service`, with a JSON `input`.',
    kind: 'write', schema: procedure, direct: query.extend({ input: record.optional() }), plan: generic('xrpc_procedure'),
  }),
}

// ---- Spaces: private and shared records, on the account's own server ----

/** The acting account, the space, and a scope builder for exactly that space. */
async function inSpace(env: Env, a: { space: string; asGroup?: string }) {
  const who = await acting(env, a.asGroup)
  const r = ref(a.space)
  return { ...who, r, grant: (g: Parameters<typeof spaceScope>[2]) => spaceScope(r, who.self, g) }
}
const reader = (env: Env, s: Session | undefined, at?: GroupAt) => at ? groupClient(env, s, at).reader() : person(env, s).reader()
const spaceBody = (s: Session | undefined, a: { space: string }, rest: object) => json({ space: a.space, repo: need(s).did, ...rest })

async function spaceWrites(env: Env, a: { space: string; asGroup?: string }, batch: z.output<ReturnType<typeof writes>>) {
  writable(batch.map(w => w.collection))
  const { as, grant } = await inSpace(env, a)
  return {
    as, scopes: batch.map(w => grant({ action: [w.$type.endsWith('#create') ? 'create' : 'update'], collection: [w.collection] })),
    // Only ever the space method: an unavailable space fails, it never becomes a public write.
    run: async (s: Session | undefined) => result(await need(s).handle('/xrpc/com.atproto.space.applyWrites', spaceBody(s, a, { writes: batch.map(typed) }))),
  }
}
const policy = z.looseObject({ $type: z.string().refine(v => /\.policy$/.test(v), 'a policy type, such as com.atproto.memberspace.policy') })
const spaceMember = z.strictObject({ did, read: z.boolean(), write: z.boolean() })

const spaceTools = {
  space_list: def({
    description: 'List the spaces the account has a repository in, a page at a time. Filter by `spaceType` and `authority` to keep the permission narrow: without `spaceType` this asks to list spaces of every type. With asGroup, prefer a `spaceType`: without one the group host answers with read access to each space your roles read, so that is what is asked for.',
    kind: 'read', schema: z.strictObject({ spaceType: nsid.optional(), authority: did.optional(), limit, cursor, asGroup }),
    plan: async (a, env) => {
      const { as, self } = await acting(env, a.asGroup)
      // A group host turns a read-only grant for every type into `read` on each space the member's
      // roles read. Asking for exactly that keeps the answer within what was asked.
      const wide = as !== undefined && a.spaceType === undefined
      return {
        as, scopes: [wide
          ? spaceScope({ type: '*', authority: a.authority ?? self }, self, { action: ['read'] })
          : spaceScope({ type: a.spaceType ?? '*', authority: a.authority ?? '*' }, self, { action: ['read_self'] })],
        run: s => xrpc(need(s), 'com.atproto.space.listSpaces', { params: { spaceType: a.spaceType, spaceDid: a.authority, limit: a.limit, cursor: a.cursor } }),
      }
    },
  }),
  space_get: def({
    description: 'Inspect a space. Its authority gets the policy from its own server. Anyone else who may read it gets the published policy record, if the space publishes one.',
    kind: 'read', schema: z.strictObject({ space, asGroup }),
    plan: async (a, env) => {
      const { as, at, self, r, grant } = await inSpace(env, a)
      const own = r.authority === self
      return {
        as, scopes: [grant({ action: [own ? 'read_self' : 'read'] })],
        run: async s => own
          ? xrpc(need(s), 'com.atproto.space.getSpace', { params: { space: a.space } })
          : { space: a.space, published: await reader(env, s, at).get({ space: a.space, repo: r.authority, collection: 'com.atproto.space.policy', rkey: 'self' }) },
      }
    },
  }),
  space_members: def({
    description: 'List the members of a memberspace with their read and write access. Authority only.',
    kind: 'read', schema: z.strictObject({ space, limit: z.int().min(1).max(1000).optional(), cursor, asGroup }),
    plan: async (a, env) => {
      const { as, grant } = await inSpace(env, a)
      return { as, scopes: [grant({ action: ['read_self'] })], run: s => xrpc(need(s), 'com.atproto.memberspace.listMembers', { params: { space: a.space, limit: a.limit, cursor: a.cursor } }) }
    },
  }),
  space_writers: def({
    description: 'List the accounts that have written in a space, as its authority tracks them.',
    kind: 'read', schema: z.strictObject({ space, asGroup }),
    plan: async (a, env) => {
      const { as, at, grant } = await inSpace(env, a)
      return { as, scopes: [grant({ action: ['read'] })], run: async s => ({ writers: await reader(env, s, at).writers(a.space) }) }
    },
  }),
  space_list_records: def({
    description: 'List records in a space. Your own by default, paginated with `cursor`. With `repo`, another writer\'s records, read with a space credential and CID-checked: up to `limit` (max 1000), no cursor, `cutOff` says whether more exist.',
    kind: 'read', schema: z.strictObject({ space, repo: did.optional(), collection: nsid.optional(), limit: z.int().min(1).max(1000).optional(), cursor, asGroup }),
    plan: async (a, env) => {
      const { as, at, self, grant } = await inSpace(env, a)
      const own = a.repo === undefined || a.repo === self
      if (!own && a.cursor) throw new Failure('No cursor for another writer\'s records. Raise limit instead.')
      return {
        as, scopes: [grant({ action: [own ? 'read_self' : 'read'] })],
        run: async s => own
          ? xrpc(need(s), 'com.atproto.space.listRecords', { params: { space: a.space, repo: need(s).did, collection: a.collection, limit: a.limit, cursor: a.cursor } })
          : reader(env, s, at).list({ space: a.space, repo: a.repo!, collection: a.collection, max: a.limit ?? 50 }),
      }
    },
  }),
  space_get_record: def({
    description: 'Read one record in a space. Another writer\'s record is read with a space credential and checked against its MAC and CID.',
    kind: 'read', schema: z.strictObject({ space, repo: did.optional(), collection: nsid, rkey, asGroup }),
    plan: async (a, env) => {
      const { as, at, self, grant } = await inSpace(env, a)
      const own = a.repo === undefined || a.repo === self
      return {
        as, scopes: [grant({ action: [own ? 'read_self' : 'read'] })],
        run: async s => {
          if (own) return xrpc(need(s), 'com.atproto.space.getRecord', { params: { space: a.space, repo: need(s).did, collection: a.collection, rkey: a.rkey } })
          const found = await reader(env, s, at).get({ space: a.space, repo: a.repo!, collection: a.collection, rkey: a.rkey })
          if (!found) throw new Failure('Record not found.')
          return found
        },
      }
    },
  }),
  space_get_blob: def({
    description: 'Download a blob cited by a record in a space, verified against its CID. Returns base64 `data`. Never available at a public address.',
    kind: 'read', schema: z.strictObject({ space, repo: did.optional(), cid, maxBytes, asGroup }),
    plan: async (a, env) => {
      const { as, at, self, grant } = await inSpace(env, a)
      const own = a.repo === undefined || a.repo === self
      const max = a.maxBytes ?? 5 * 1024 ** 2
      return {
        as, scopes: [grant({ action: [own ? 'read_self' : 'read'] })],
        run: async s => {
          if (!own) {
            const data = await reader(env, s, at).blob({ space: a.space, repo: a.repo!, cid: a.cid }, max)
            if (!data) throw new Failure('Blob not found.')
            return { cid: a.cid, size: data.length, bytes: data }
          }
          const response = await need(s).handle(path('com.atproto.space.getBlob', { space: a.space, repo: need(s).did, cid: a.cid }))
          if (!response.ok) throw new Failure(`XRPC failed: HTTP ${response.status}.`)
          return verified(await bytes(response, max), a.cid)
        },
      }
    },
  }),
  space_create_record: def({
    description: 'Create a record in a space, in the acting account\'s own repository there. Never written publicly.',
    kind: 'write', schema: z.strictObject({ space, collection: nsid, record, rkey: rkey.optional(), asGroup }),
    plan: async (a, env) => {
      writable([a.collection])
      const { as, grant } = await inSpace(env, a)
      return {
        as, scopes: [grant({ action: ['create'], collection: [a.collection] })],
        run: async s => result(await need(s).handle('/xrpc/com.atproto.space.createRecord', spaceBody(s, a, {
          collection: a.collection, ...(a.rkey && { rkey: a.rkey }), record: { ...a.record, $type: a.collection },
        }))),
      }
    },
  }),
  space_put_record: def({
    description: 'Replace an existing record in a space. Never creates.',
    kind: 'write', schema: z.strictObject({ space, collection: nsid, record, rkey, asGroup }),
    plan: async (a, env) => {
      const call = await spaceWrites(env, a, [{ $type: 'com.atproto.space.applyWrites#update', collection: a.collection, rkey: a.rkey, value: a.record }])
      // The hint names the space tool: a failed private write must never point at a public one.
      return { ...call, run: s => call.run(s).then(first, hint('space_put_record')) }
    },
  }),
  space_apply_writes: def({
    description: 'Apply up to 200 creates and updates in one space atomically. Deletes are disabled.',
    kind: 'write', schema: z.strictObject({ space, writes: writes('space'), asGroup }),
    plan: (a, env) => spaceWrites(env, a, a.writes),
  }),
  space_create: def({
    description: 'Create a space of `spaceType` under an explicit policy object with `$type` (personalspace, memberspace or managedspace; `org.atgrp.policy` as a group). `skey` defaults to a new key.',
    kind: 'write', schema: z.strictObject({ spaceType: nsid, skey: rkey.optional(), policy, asGroup }),
    plan: async (a, env) => {
      const { as, self } = await acting(env, a.asGroup)
      return {
        as, scopes: [spaceScope({ type: a.spaceType, authority: self, key: a.skey }, self, { action: ['read_self'], manage: ['create'] })],
        run: s => xrpc(need(s), 'com.atproto.space.createSpace', { body: { spaceType: a.spaceType, ...(a.skey && { skey: a.skey }), policy: a.policy } }),
      }
    },
  }),
  space_put_members: def({
    description: 'Add up to 100 members to a memberspace, or give members more access. Authority only. Taking read or write away from an existing member needs destructive tools enabled.',
    kind: 'write', schema: z.strictObject({ space, members: z.array(spaceMember).min(1).max(100), asGroup }),
    plan: async (a, env) => {
      const { as, grant } = await inSpace(env, a)
      return { as, scopes: [grant({ action: ['read_self'], manage: ['update'] })], run: async s => {
        if (!env.ctx.destructive) {
          const now = new Map<string, { read: boolean; write: boolean }>()
          for (let cursor: string | undefined, pages = 0; ; pages++) {
            const page = await xrpc(need(s), 'com.atproto.memberspace.listMembers', { params: { space: a.space, limit: 1000, cursor } })
            for (const m of page.members ?? []) now.set(m.did, m)
            if (!page.cursor || page.cursor === cursor || pages > 100) { if (page.cursor) throw new Failure('Member list too long to check. Enable destructive tools to change access.'); break }
            cursor = page.cursor
          }
          const reduced = a.members.some(m => { const was = now.get(m.did); return was && ((was.read && !m.read) || (was.write && !m.write)) })
          if (reduced) throw new Failure('This takes access away from an existing member. Destructive tools are disabled.')
        }
        return xrpc(need(s), 'com.atproto.memberspace.putMembers', { body: { space: a.space, members: a.members } })
      } }
    },
  }),
  space_remove_members: def({
    description: 'Remove up to 100 members from a memberspace. Their records stay in their own repositories.',
    kind: 'destructive', schema: z.strictObject({ space, dids: z.array(did).min(1).max(100), asGroup }),
    plan: async (a, env) => {
      const { as, grant } = await inSpace(env, a)
      return { as, scopes: [grant({ action: ['read_self'], manage: ['update'] })], run: s => xrpc(need(s), 'com.atproto.memberspace.removeMembers', { body: { space: a.space, dids: a.dids } }) }
    },
  }),
  space_update: def({
    description: 'Replace a space\'s whole policy. Changing the policy type can discard its member list.',
    kind: 'destructive', schema: z.strictObject({ space, policy, asGroup }),
    plan: async (a, env) => {
      const { as, grant } = await inSpace(env, a)
      return { as, scopes: [grant({ action: ['read_self'], manage: ['update'] })], run: s => xrpc(need(s), 'com.atproto.space.updateSpace', { body: { space: a.space, policy: a.policy } }) }
    },
  }),
}

// ---- Atmosphere Groups: as a person at the group's host, or as the group ----

const page = { limit, cursor }
/** Scopes for a session as the group, in its own spaces. The host narrows them to the approving member's roles. */
const own = (r: { type: string; authority: string; key?: string }, g: string, grant: Parameters<typeof spaceScope>[2]) => spaceScope(r, g, grant)

// Invites live in each invitee's own inbox space. This is the one shape a group host grants for them.
const INVITES = spaceScope({ type: 'org.atgrp.inbox', authority: '*', key: 'self' }, '', { action: ['read_self', 'create', 'update', 'delete'], collection: ['org.atgrp.invite'] })

const groupTools = {
  group_resolve: def({
    description: 'Find a group by handle or DID: its DID, checked host, and public profile when its meta space is open to everyone. Fails for an account that is not a group. No account needed.',
    kind: 'read', schema: z.strictObject({ group }),
    plan: (a, env) => ({
      run: async () => {
        const g = await locate(env, a.group)
        return { ...g, meta: await env.ctx.groups.readPublicMeta(g) }
      },
    }),
  }),
  group_host: def({
    description: 'Check that a server is a group host and get its DID. No account needed.',
    kind: 'read', schema: z.strictObject({ host: origin }),
    plan: (a, env) => ({ run: () => hostOf(env, a.host) }),
  }),
  group_list: def({
    description: 'List your groups. With `host`: the groups you are in at that host. Without: the groups your own server lists you as having confirmed in, at any host.',
    kind: 'read', schema: z.strictObject({ host: origin.optional(), max: z.int().min(1).max(500).optional() }),
    plan: async (a, env) => {
      if (!a.host) return { scopes: [CONFIRMED_GROUPS_SCOPE], run: s => person(env, s).listConfirmedGroups({ max: a.max }) }
      const host = await hostOf(env, a.host)
      return { scopes: [hostScope(GET_ACTOR_GROUPS, host.did)], run: s => person(env, s).getGroups(host.origin, { max: a.max }) }
    },
  }),
  group_get: def({
    description: 'Inspect a group as its host shows it to you: profile, your membership, roles and allowed actions, and for members the member count, roles and spaces with their policies.',
    kind: 'read', schema: z.strictObject({ group }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [GET_GROUP]); return { scopes, run: s => person(env, s).getGroupView(g) } },
  }),
  group_members: def({
    description: 'List a page of a group\'s members with their roles and handles. `q` filters by part of a handle or DID.',
    kind: 'read', schema: z.strictObject({ group, q: z.string().max(253).optional(), ...page }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [LIST_MEMBERS]); return { scopes, run: s => person(env, s).listMembers(g, a) } },
  }),
  group_list_records: def({
    description: 'List a page of the records in one of a group\'s spaces, every member\'s, newest first, from the host\'s index. Each record is CID-checked. Filter by `collection`, `field` and `equals`, or one `uri`.',
    kind: 'read', schema: z.strictObject({ group, space, collection: nsid.optional(), field: z.string().optional(), equals: z.string().optional(), uri: z.string().optional(), ...page }),
    plan: async (a, env) => {
      const { g, scopes } = await atHost(env, a.group, [LIST_SPACE_RECORDS])
      const { group: _, space: uri, ...options } = a
      return { scopes, run: s => person(env, s).listSpaceRecords(g, uri, options) }
    },
  }),
  group_get_blob: def({
    description: 'Download a blob cited by a record in one of a group\'s spaces, read through the host with your access and verified against its CID. Returns base64 `data`.',
    kind: 'read', schema: z.strictObject({ group, space, repo: did, cid, maxBytes }),
    plan: async (a, env) => {
      const { g, scopes } = await atHost(env, a.group, [GET_SPACE_BLOB])
      return { scopes, run: async s => {
        const data = await person(env, s).getSpaceBlob(g, a, a.maxBytes ?? 5 * 1024 ** 2)
        if (!data) throw new Failure('Blob not found.')
        return { cid: a.cid, size: data.length, bytes: data }
      } }
    },
  }),
  group_invites: def({
    description: 'List your waiting invites at one group host.',
    kind: 'read', schema: z.strictObject({ host: origin }),
    plan: async (a, env) => { const host = await hostOf(env, a.host); return { scopes: [hostScope(GET_ACTOR_INVITES, host.did)], run: async s => ({ invites: await person(env, s).getInvites(host.origin) }) } },
  }),
  group_join_requests: def({
    description: 'List waiting requests to join, for a member whose roles may admit.',
    kind: 'read', schema: z.strictObject({ group, ...page }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [LIST_JOIN_REQUESTS]); return { scopes, run: s => person(env, s).listJoinRequests(g, a) } },
  }),
  group_sent_invites: def({
    description: 'List the group\'s invites that still wait, for a member whose roles may invite.',
    kind: 'read', schema: z.strictObject({ group, ...page }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [LIST_INVITES]); return { scopes, run: s => person(env, s).listSentInvites(g, a) } },
  }),
  group_join: def({
    description: 'Ask to join a group, or accept its invite. Returns `admitted` or `pending`. When admitted, your confirmation is written into the group\'s members space.',
    kind: 'write', schema: z.strictObject({ group, message: z.string().max(20000).optional(), invite: z.string().optional() }),
    plan: async (a, env) => {
      const { g, scopes } = await atHost(env, a.group, [REQUEST_JOIN], (g, me) => [spaceScope(members(g.did), me, { action: ['create'], collection: [CONFIRMATION_COLLECTION] })])
      return { scopes, run: s => person(env, s).requestJoin(g, { message: a.message, invite: a.invite }) }
    },
  }),
  group_cancel_join: def({
    description: 'Withdraw your own waiting request to join.',
    kind: 'write', schema: z.strictObject({ group }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [CANCEL_JOIN_REQUEST]); return { scopes, run: async s => ({ status: await person(env, s).cancelJoinRequest(g) }) } },
  }),
  group_decline_invite: def({
    description: 'Turn down a group\'s invite. The group may invite you again.',
    kind: 'write', schema: z.strictObject({ group }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [DECLINE_INVITE]); return { scopes, run: async s => { await person(env, s).declineInvite(g); return {} } } },
  }),
  group_deny_join: def({
    description: 'Turn down someone\'s request to join, as a member whose roles may admit. They may ask again.',
    kind: 'write', schema: z.strictObject({ group, member: did }),
    plan: async (a, env) => { const { g, scopes } = await atHost(env, a.group, [DENY_JOIN_REQUEST]); return { scopes, run: async s => { await person(env, s).denyJoinRequest(g, a.member); return {} } } },
  }),
  group_leave: def({
    description: 'Leave a group and delete your confirmation there.',
    kind: 'destructive', schema: z.strictObject({ group }),
    plan: async (a, env) => {
      const { g, scopes } = await atHost(env, a.group, [LEAVE_GROUP], (g, me) => [spaceScope(members(g.did), me, { action: ['delete'], collection: [CONFIRMATION_COLLECTION] })])
      return { scopes, run: s => person(env, s).leaveGroup(g) }
    },
  }),
  group_can_create: def({
    description: 'Whether your account may start a group at a host.',
    kind: 'read', schema: z.strictObject({ host: origin }),
    plan: async (a, env) => { const host = await hostOf(env, a.host); return { scopes: [hostScope(GET_VIEWER, host.did)], run: async s => ({ canCreateGroup: await person(env, s).canCreateGroup(host) }) } },
  }),
  group_redeem_code: def({
    description: 'Spend one use of a host\'s invite code to become a founder there. Not retried: check group_can_create afterwards. Keep codes out of logs.',
    kind: 'write', schema: z.strictObject({ host: origin, code: z.string().min(1).max(256) }),
    plan: async (a, env) => { const host = await hostOf(env, a.host); return { scopes: [hostScope(REDEEM_INVITE_CODE, host.did)], run: async s => { await person(env, s).redeemInviteCode(host, a.code); return {} } } },
  }),
  group_create: def({
    description: 'Start a group at a host, as its first admin. `handle` is the full handle under the host\'s group domain. Never retried: after an uncertain result, resolve the handle before trying again.',
    kind: 'write',
    schema: z.strictObject({ host: origin, handle: z.string().max(253), displayName: z.string().min(1).max(640), description: z.string().max(20000).optional(), metaPublicRead: z.boolean(), joinPolicy: z.enum(JOIN_POLICIES) }),
    plan: async (a, env) => {
      const host = await hostOf(env, a.host)
      const { host: _, ...input } = a
      return { scopes: [hostScope(CREATE_GROUP, host.did)], run: s => person(env, s).createGroup(host, input) }
    },
  }),
  group_admit: def({
    description: 'As the group: let in someone who asked to join, with the group\'s default roles or `roles`.',
    kind: 'write', schema: z.strictObject({ asGroup: actAs, member: did, roles: z.array(z.string()).max(100).optional() }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      return { as: g.did, scopes: [own(members(g.did), g.did, { action: ['read', 'create'], collection: ['org.atgrp.membership'] })], run: s => groupClient(env, s, g).admit(a.member, { roles: a.roles }) }
    },
  }),
  group_invite: def({
    description: 'As the group: invite a person by writing an invite into their inbox space.',
    kind: 'write', schema: z.strictObject({ asGroup: actAs, person: did, message: z.string().max(20000).optional(), expiresAt: z.iso.datetime().optional() }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      return { as: g.did, scopes: [INVITES], run: s => groupClient(env, s, g).invite(a.person, { message: a.message, expiresAt: a.expiresAt }) }
    },
  }),
  group_update_about: def({
    description: 'As the group: change the fields given in its profile and keep the rest. `null` clears a field.',
    kind: 'write', schema: z.strictObject({ asGroup: actAs, displayName: z.string().min(1).optional(), description: z.string().nullable().optional(), website: z.string().nullable().optional() }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      const { asGroup: _, ...changes } = a
      return { as: g.did, scopes: [own(meta(g.did), g.did, { action: ['read', 'create', 'update'], collection: ['org.atgrp.about'] })], run: s => groupClient(env, s, g).updateAbout(changes) }
    },
  }),
  group_set_join_policy: def({
    description: 'As the group: set who may join: open, approval or invite.',
    kind: 'write', schema: z.strictObject({ asGroup: actAs, joinPolicy: z.enum(JOIN_POLICIES) }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      return { as: g.did, scopes: [own(meta(g.did), g.did, { action: ['read', 'create', 'update'], collection: ['org.atgrp.config'] })], run: async s => { await groupClient(env, s, g).setJoinPolicy(a.joinPolicy); return {} } }
    },
  }),
  group_set_roles: def({
    description: 'As the group: replace a member\'s roles. Can take access away.',
    kind: 'destructive', schema: z.strictObject({ asGroup: actAs, member: did, roles: z.array(z.string()).min(1).max(100) }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      return { as: g.did, scopes: [own(members(g.did), g.did, { action: ['read', 'update'], collection: ['org.atgrp.membership'] })], run: s => groupClient(env, s, g).setMemberRoles(a.member, a.roles) }
    },
  }),
  group_remove_member: def({
    description: 'As the group: put a member out by deleting their membership.',
    kind: 'destructive', schema: z.strictObject({ asGroup: actAs, member: did }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      return { as: g.did, scopes: [own(members(g.did), g.did, { action: ['read', 'delete'], collection: ['org.atgrp.membership'] })], run: async s => { await groupClient(env, s, g).removeMember(a.member); return {} } }
    },
  }),
  group_revoke_invite: def({
    description: 'As the group: take back a waiting invite, by its record URI.',
    kind: 'destructive', schema: z.strictObject({ asGroup: actAs, invite: z.string() }),
    plan: async (a, env) => {
      await env.me()
      const g = await locate(env, a.asGroup)
      return { as: g.did, scopes: [INVITES], run: async s => { await groupClient(env, s, g).revokeInvite(a.invite); return {} } }
    },
  }),
}

export const registry = { ...repoTools, ...spaceTools, ...groupTools, ...helperTools }
export type ToolName = keyof typeof registry
export type ToolArgs<K extends ToolName> = z.input<(typeof registry)[K]['schema']>

/** The tools an MCP client sees. Destructive ones only when enabled. Record deletes do not exist. */
export const tools = (destructive = false) => Object.entries(registry as Record<string, Def>)
  .filter(([, d]) => destructive || d.kind !== 'destructive')
  .map(([name, d]) => ({
    name, description: d.description, inputSchema: z.toJSONSchema(d.schema),
    annotations: { readOnlyHint: d.kind === 'read', destructiveHint: d.kind === 'destructive' },
  }))

/** Validates arguments and works out what a call needs, without touching credentials unless the tool asks who is acting. */
export async function prepare(name: string, args: unknown, env: Env) {
  if (!Object.hasOwn(registry, name)) throw new Failure('Unknown tool.')
  const d = (registry as Record<string, Def>)[name]!
  if (d.kind === 'destructive' && !env.ctx.destructive) throw new Failure('Destructive tools are disabled. Enable them explicitly with --destructive.')
  const parsed = (env.direct && d.direct || d.schema).safeParse(args)
  if (!parsed.success) {
    const issues = parsed.error.issues.slice(0, 3).map(i => {
      // Unknown keys and arbitrary parameter names are user data, not schema text.
      const field = i.path[0] === 'params' ? 'params' : i.path.join('.') || 'input'
      const reason = i.code === 'unrecognized_keys' ? 'unexpected field; check the tool schema' : i.message
      const writeType = /^writes\.\d+\.\$type$/.test(field)
      return `${field}: ${reason}${writeType ? '. Deletes are disabled.' : ''}`
    })
    throw new Failure(`Invalid arguments: ${issues.join('; ')}`)
  }
  return d.plan(parsed.data, env)
}
