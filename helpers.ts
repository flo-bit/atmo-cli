// Credential-free helpers built on atcute: identity, public reads, lexicons, validation, TIDs, CIDs, facets.
import { tokenize, type Token } from '@atcute/bluesky-richtext-parser'
import { findExternalReferences, parseLexiconRef, type LexiconDoc } from '@atcute/lexicon-doc'
import { RecordValidator } from '@atcute/lexicon-doc/validations'
import { isActorIdentifier, isDid, isHandle, type Did, type Nsid } from '@atcute/lexicons/syntax'
import * as TID from '@atcute/tid'
import { originRefusal, type GroupAt } from '@atmo-dev/groups'
import { blobCid, pictureType, recordCid } from '@atmo-dev/groups/space'
import { z } from 'zod'
import { Failure, actor, bytes, cid, def, maxBytes, nsid, path, record, result, rkey, type Account, type Actors, type Ctx } from './core'

function lookupFailure(e: unknown, signal: AbortSignal, message = 'Could not resolve handle or DID.'): never {
  signal.throwIfAborted()
  if (e instanceof Failure || e instanceof Error && ['AbortError', 'TimeoutError'].includes(e.name)) throw e
  throw new Failure(message)
}

/** A verified account: a handle must point back at its DID, and the server must be a public HTTPS host. */
export async function resolve(actors: Actors, id: string, signal: AbortSignal) {
  if (!isActorIdentifier(id)) throw new Failure('Invalid handle or DID.')
  const found = await actors.resolve(id, { signal }).catch(e => lookupFailure(e, signal))
  if (!isDid(id) && found.handle.toLowerCase() !== id.toLowerCase()) throw new Failure('Unverified handle.')
  const pds = new URL(found.pds)
  // A DID document can name any host. Refuse private, loopback and non-HTTPS targets.
  if (originRefusal(pds)) throw new Failure('Invalid public PDS.')
  return { did: found.did, handle: found.handle === 'handle.invalid' ? undefined : found.handle, pds: pds.origin }
}

type PublicCall = { name: string; url: string; publicRepo?: string; localLookup: boolean }
/** Public repository reads and identity lookups. Never uses an OAuth session. */
export async function publicRead(call: PublicCall, signal: AbortSignal, actors: Actors, get: typeof fetch = fetch) {
  const url = new URL(call.url, 'https://localhost')
  const p = url.searchParams
  if (call.localLookup) {
    const handle = p.get('handle'), did = p.get('did'), id = p.get('identifier')
    if (url.pathname.endsWith('.resolveHandle') && isHandle(handle)) return { did: await actors.handleResolver.resolve(handle, { signal }).catch(e => lookupFailure(e, signal)) }
    if (url.pathname.endsWith('.resolveDid') && isDid(did)) return { didDoc: await actors.didDocumentResolver.resolve(did, { signal }).catch(e => lookupFailure(e, signal)) }
    if (url.pathname.endsWith('.resolveIdentity') && isActorIdentifier(id)) {
      const { did, handle } = await resolve(actors, id, signal)
      return { did, handle, didDoc: await actors.didDocumentResolver.resolve(did, { signal }).catch(e => lookupFailure(e, signal)) }
    }
    throw new Failure('Invalid identity parameters.')
  }
  if (!call.publicRepo) throw new Failure('Invalid repository.')
  const found = await resolve(actors, call.publicRepo, signal)
  p.set('repo', found.did)
  const response = await get(new URL(url.pathname + url.search, found.pds), { signal, redirect: 'error', credentials: 'omit' })
  return result(response)
}

/**
 * A group, fail closed: a handle must verify both ways, the account's server must be a checked
 * group host (its own DID document names a group host service at that address), and that server
 * is the one the group's sessions are issued by. An ordinary account is never a group.
 */
export async function verifyGroup(ctx: Pick<Ctx, 'groups'>, name: string): Promise<GroupAt & { did: Did; hostDid: string }> {
  const id = name.replace(/^@/, '')
  const found = await ctx.groups.resolveGroup(id)
  if (!found) throw new Failure('Group not found, or its host is not a public HTTPS server.')
  if (!isDid(id) && found.handle !== id.toLowerCase()) throw new Failure('Unverified group handle.')
  const host = await ctx.groups.hostInfo(found.origin)
  return { did: found.did as Did, origin: host.origin, hostDid: host.did }
}

/** An account's public name and picture, from its own repository on its own server. Best effort. */
export async function profile(ctx: Pick<Ctx, 'fetch'>, account: { did: string; pds: string }, signal: AbortSignal): Promise<Pick<Account, 'displayName' | 'avatar'>> {
  try {
    const url = new URL(path('com.atproto.repo.getRecord', { repo: account.did, collection: 'app.bsky.actor.profile', rkey: 'self' }), account.pds)
    const { value } = await result(await ctx.fetch(url, { signal, redirect: 'error', credentials: 'omit' }))
    const avatar = value?.avatar?.ref?.$link
    return { displayName: typeof value?.displayName === 'string' ? value.displayName.slice(0, 640) : undefined, avatar: typeof avatar === 'string' && /^[a-z0-9]{20,100}$/.test(avatar) ? avatar : undefined }
  } catch { return {} }
}
/** A picture blob for the picker: verified against its CID, and only PNG, JPEG or WebP by its bytes. */
export async function picture(ctx: Pick<Ctx, 'actors' | 'fetch'>, did: Did, blob: string, signal: AbortSignal) {
  const { bytes: data } = await publicBlob(ctx, did, blob, 1024 ** 2, signal)
  const type = pictureType(data)
  if (!type) throw new Failure('Not a picture.')
  return { type, data }
}

/** A public blob, checked against its CID. */
export async function publicBlob(ctx: Pick<Ctx, 'actors' | 'fetch'>, repo: string, blob: string, max: number, signal: AbortSignal) {
  const found = await resolve(ctx.actors, repo, signal)
  const url = new URL(path('com.atproto.sync.getBlob', { did: found.did, cid: blob }), found.pds)
  const response = await ctx.fetch(url, { signal, redirect: 'error', credentials: 'omit' })
  if (!response.ok) throw new Failure(`XRPC failed: HTTP ${response.status}.`)
  return verified(await bytes(response, max), blob)
}
export async function verified(data: Uint8Array, expected: string) {
  if (await blobCid(data) !== expected) throw new Failure('Blob does not match its CID.')
  return { cid: expected, size: data.length, bytes: data }
}

const getLexicon = (ctx: Pick<Ctx, 'lexicons'>, id: Nsid, signal: AbortSignal) =>
  ctx.lexicons.resolve(id, signal).catch(e => lookupFailure(e, signal, 'Could not resolve lexicon. Check the NSID and its published schema.'))

/** A lexicon and every lexicon it references, from the namespace authority's own repository. */
export async function lexicons(ctx: Pick<Ctx, 'lexicons'>, root: Nsid, signal: AbortSignal) {
  const docs: Record<string, LexiconDoc> = {}
  const queue = [root]
  for (let id; (id = queue.shift());) {
    if (docs[id]) continue
    if (Object.keys(docs).length >= 40) throw new Failure('Lexicon references too many documents.')
    const doc = docs[id] = await getLexicon(ctx, id, signal)
    for (const ref of findExternalReferences(doc)) queue.push(parseLexiconRef(ref, id).nsid)
  }
  return docs
}

type Part = 'record' | 'params' | 'input' | 'output'
/** Validates a record, or the params, input or output of an XRPC method, against published lexicons. */
export async function validate(ctx: Pick<Ctx, 'lexicons'>, id: Nsid, part: Part, value: unknown, signal: AbortSignal, key?: string) {
  const docs = await lexicons(ctx, id, signal)
  const main = docs[id]!.defs.main as any
  let object = value
  if (part === 'record') {
    if (main?.type !== 'record') throw new Failure(`${id} is not a record.`)
    object = { $type: id, ...(value as object) }
  } else {
    const schema = part === 'params' ? main?.parameters && { ...main.parameters, type: 'object' } : main?.[part]?.schema
    if (!schema) throw new Failure(`${id} has no ${part} schema.`)
    // atcute validates records, so wrap the schema in one.
    const wrapped = schema.type === 'object' ? { type: 'ref', ref: '#atpTarget' } : schema
    docs[id] = { ...docs[id]!, defs: { ...docs[id]!.defs, atpTarget: schema, main: {
      type: 'record', key: 'any', record: { type: 'object', required: ['value'], properties: { value: wrapped } },
    } } } as LexiconDoc
    object = { $type: id, value }
  }
  const checked = new RecordValidator(docs, id).try({ key: key ?? null, object }) as { ok: boolean; issues?: { code: string; path: unknown[] }[] }
  const at = (path: unknown[]) => path.join('.').replace(part === 'record' ? /^$/ : /^object\.value\.?/, '')
  return checked.ok ? { valid: true } : { valid: false, issues: checked.issues?.map(i => ({ code: i.code, path: at(i.path) })) }
}

const flat = (tokens: Token[]): string => tokens.map(t => 'children' in t ? flat(t.children) : t.type === 'text' ? t.content : t.type === 'escape' ? t.escaped : t.raw).join('')
/** Bluesky rich text: `@handle`, `#tag`, links and `[text](url)` become facets with UTF-8 byte offsets. */
export async function facets(actors: Pick<Actors, 'handleResolver'>, source: string, signal: AbortSignal) {
  let text = ''
  const out: { index: { byteStart: number; byteEnd: number }; features: Record<string, string>[] }[] = []
  const add = (piece: string, feature?: Record<string, string>) => {
    const byteStart = Buffer.byteLength(text)
    text += piece
    if (feature) out.push({ index: { byteStart, byteEnd: Buffer.byteLength(text) }, features: [feature] })
  }
  const $ = (type: string) => `app.bsky.richtext.facet#${type}`
  for (const t of tokenize(source)) {
    if (t.type === 'mention' && isHandle(t.handle)) {
      const did = await actors.handleResolver.resolve(t.handle, { signal }).catch(() => undefined)
      add(t.raw, did && { $type: $('mention'), did })
    } else if (t.type === 'topic') add(t.raw, { $type: $('tag'), tag: t.name })
    else if (t.type === 'autolink') add(t.raw, { $type: $('link'), uri: t.url })
    else if (t.type === 'link') add(flat(t.children), { $type: $('link'), uri: t.url })
    else add(flat([t]))
  }
  return { text, facets: out }
}

const anonymous = <T>(run: (signal: AbortSignal) => Promise<T>) => ({ run: (_: unknown, signal: AbortSignal) => run(signal) })

export const helperTools = {
  resolve_identity: def({
    description: 'Resolve a handle or DID to its verified DID, handle, PDS and DID document. No account needed.',
    kind: 'read', schema: z.strictObject({ actor }),
    plan: (a, { ctx }) => anonymous(async signal => {
      const found = await resolve(ctx.actors, a.actor, signal)
      return { ...found, didDoc: await ctx.actors.didDocumentResolver.resolve(found.did as Did<'plc' | 'web'>, { signal }).catch(e => lookupFailure(e, signal)) }
    }),
  }),
  get_blob: def({
    description: 'Download a public blob from an account and verify it against its CID. Returns base64 `data`.',
    kind: 'read', schema: z.strictObject({ repo: actor, cid, maxBytes }),
    plan: (a, { ctx }) => anonymous(signal => publicBlob(ctx, a.repo, a.cid, a.maxBytes ?? 5 * 1024 ** 2, signal)),
  }),
  get_lexicon: def({
    description: 'Fetch the published lexicon for an NSID from its namespace authority (DNS, then the signed record).',
    kind: 'read', schema: z.strictObject({ nsid }),
    plan: (a, { ctx }) => anonymous(signal => getLexicon(ctx, a.nsid, signal)),
  }),
  validate: def({
    description: 'Validate a record (with optional rkey), or XRPC params, input or output, against the published lexicon. Supply exactly one of record, params, input, output.',
    kind: 'read',
    schema: z.strictObject({ nsid, rkey: rkey.optional(), record: record.optional(), params: record.optional(), input: z.unknown().optional(), output: z.unknown().optional() }),
    plan: (a, { ctx }) => anonymous(signal => {
      const parts = (['record', 'params', 'input', 'output'] as const).filter(p => a[p] !== undefined)
      if (parts.length !== 1) throw new Failure('Supply exactly one of record, params, input, output.')
      return validate(ctx, a.nsid, parts[0]!, a[parts[0]!], signal, a.rkey)
    }),
  }),
  tid: def({
    description: 'Create a new TID record key, or decode one into its timestamp.',
    kind: 'read', schema: z.strictObject({ tid: z.string().optional() }),
    plan: a => anonymous(async () => {
      if (a.tid === undefined) return { tid: TID.now() }
      if (!TID.validate(a.tid)) throw new Failure('Invalid TID.')
      return { tid: a.tid, createdAt: new Date(TID.parse(a.tid).timestamp / 1000).toISOString() }
    }),
  }),
  cid: def({
    description: 'Compute the CID of a record (DAG-CBOR) or of base64 blob `data` (raw).',
    kind: 'read', schema: z.strictObject({ record: record.optional(), data: z.base64().max(6990508).optional() }),
    plan: a => anonymous(async () => {
      if ((a.record === undefined) === (a.data === undefined)) throw new Failure('Supply record or data.')
      return { cid: a.record ? await recordCid(a.record) : await blobCid(Buffer.from(a.data!, 'base64')) }
    }),
  }),
  facets: def({
    description: 'Turn text with @mentions, #tags, URLs and [text](url) links into Bluesky rich text `{ text, facets }`. Mentions are resolved to DIDs.',
    kind: 'read', schema: z.strictObject({ text: z.string().max(10000) }),
    plan: (a, { ctx }) => anonymous(signal => facets(ctx.actors, a.text, signal)),
  }),
}
