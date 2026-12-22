// Reading and building OAuth permission scopes. Values and pure checks only.
import type { AtprotoAudience, Did, Nsid } from '@atcute/lexicons/syntax'
import { scope } from '@atcute/oauth-node-client'
import { PERMISSION_SETS, groupHostAudience } from '@atmo-dev/groups'

type Params = Record<string, string[]>
const positional: Record<string, string> = { repo: 'collection', rpc: 'lxm', blob: 'accept', space: 'spaceType', include: 'nsid', account: 'attr', identity: 'attr' }
const SPACE_ACTIONS = ['read', 'create', 'update', 'delete']

function parse(raw: string): { res: string; p: Params } | undefined {
  const match = /^([a-z]+)(?::([^?]*))?(?:\?(.*))?$/.exec(raw)
  if (!match) return
  const p: Params = {}
  const add = (k: string, v: string) => (p[k] ??= []).push(v)
  try {
    for (const [k, v] of new URLSearchParams(match[3] ?? '')) add(k, v)
    if (match[2] !== undefined) add(positional[match[1]!] ?? '', decodeURIComponent(match[2]))
  } catch { return }
  return { res: match[1]!, p }
}

/** One scope in a comparable form: `repo:x?action=create` equals `repo?collection=x&action=create`. */
export function canon(raw: string) {
  const parsed = parse(raw)
  if (!parsed) return raw
  return parsed.res + '?' + Object.entries(parsed.p).flatMap(([k, vs]) => vs.map(v => `${k}=${v}`)).sort().join('&')
}
/** Scopes without duplicates, first spelling kept. */
export function unique(scopes: Iterable<string>) {
  const seen = new Set<string>()
  return [...scopes].filter(s => !seen.has(canon(s)) && seen.add(canon(s)))
}

/**
 * A scope as the single capabilities it grants, the way a PDS reads one: `[resource, ...dimensions]`.
 * Space reads ignore collections, writes exist only for a named collection, `read` includes
 * `read_self`, no `action` means all four, and a known permission set is the scopes it lists.
 * `bare`: a space write that names no collection stands for whatever its type declares.
 */
function atoms(raw: string, self?: string, bare = false): string[][] {
  const parsed = parse(raw)
  if (!parsed) return [['?', raw]]
  const { res, p } = parsed
  const each = (k: string) => p[k] ?? []
  if (res === 'include') {
    const set = PERMISSION_SETS[p.nsid?.[0] ?? '']
    return set ? set.flatMap(s => atoms(s, self, bare)) : [['include', p.nsid?.[0] ?? '', p.aud?.[0] ?? '']]
  }
  if (res === 'repo') return each('collection').flatMap(c => (p.action ?? ['create', 'update', 'delete']).map(a => ['repo', c, a]))
  if (res === 'rpc') return each('lxm').flatMap(l => each('aud').map(a => ['rpc', l, a]))
  if (res === 'blob') return each('accept').map(a => ['blob', a])
  if (res !== 'space') return [[canon(raw)]]
  const authority = p.authority?.[0] === undefined || p.authority[0] === 'self' ? self ?? 'self' : p.authority[0]
  const at = ['space', p.spaceType?.[0] ?? '', authority, p.skey?.[0] ?? '*']
  const collections = p.collection ?? (bare ? ['*'] : [])
  return [
    ...(p.action ?? SPACE_ACTIONS).flatMap(a => a === 'read' ? [[...at, 'read'], [...at, 'read_self']] : a === 'read_self' ? [[...at, a]] : collections.map(c => [...at, a, c])),
    ...each('manage').map(m => [...at, 'manage', m]),
  ]
}
const holds = (g: string[], n: string[]) => g.length === n.length && g.every((part, i) =>
  part === n[i] || (i > 0 && part === '*') || (g[0] === 'blob' && (part === '*/*' || part === `${n[i]!.split('/')[0]}/*`)))
const all = (scopes: readonly string[], self?: string, bare = false) => scopes.flatMap(s => atoms(s, self, bare))

/**
 * Whether `granted` already allows everything `needed` asks. `self` is the account the grant
 * belongs to, which `authority=self` stands for.
 */
export function covers(granted: readonly string[], needed: string, self?: string) {
  const have = all(granted, self)
  const want = atoms(needed, self)
  return want.length > 0 && want[0]![0] !== '?' && want.every(n => have.some(g => holds(g, n)))
}

/** An `include:` scope naming a permission set this code cannot expand. */
export const unknownSet = (raw: string) => { const p = parse(raw); return p?.res === 'include' && !PERMISSION_SETS[p.p.nsid?.[0] ?? ''] }

/**
 * Compares what a server granted with what was asked, by meaning, so a server may respell,
 * regroup or expand scopes. `widened`: it grants something that was not asked. `narrowed`: it
 * withholds something that was. A known permission set is an upper bound: the server expands its
 * own published copy, which may list less. An unknown set is opaque: it matches only itself, so
 * whatever a server expands it into counts as widened.
 */
export function compare(asked: readonly string[], granted: readonly string[], self?: string): 'same' | 'widened' | 'narrowed' {
  const upper = all(asked, self, true)
  const have = all(granted, self)
  if (have.some(g => !upper.some(a => holds(a, g)))) return 'widened'
  const required = all(asked.filter(a => !parse(a) || parse(a)!.res !== 'include' || unknownSet(a)), self)
  return required.every(a => have.some(g => holds(g, a))) ? 'same' : 'narrowed'
}

/**
 * Folds several grants for one space (same type, authority and key) into one: a group host's
 * approval page shows one row per space and breaks on two. One scope grants every listed action
 * on every listed collection, so a fold that would grant more than its parts is refused
 * (`undefined`). Other scopes pass through unchanged.
 */
export function fold(scopes: readonly string[], self?: string): string[] | undefined {
  const groups = new Map<string, string[]>()
  for (const s of unique(scopes).filter(s => s !== 'atproto')) {
    const p = parse(s)
    const authority = p?.p.authority?.[0]
    const id = p?.res === 'space' ? `space ${p.p.spaceType} ${!authority || authority === self ? 'self' : authority} ${p.p.skey ?? '*'}` : `one ${canon(s)}`
    groups.set(id, [...(groups.get(id) ?? []), s])
  }
  const out: string[] = []
  for (const members of groups.values()) {
    if (members.length === 1) { out.push(members[0]!); continue }
    const parts = members.map(s => parse(s)!.p)
    const union = (k: string) => [...new Set(parts.flatMap(p => p[k] ?? (k === 'action' ? SPACE_ACTIONS : [])))]
    const first = parts[0]!
    const authority = first.authority?.[0] === self ? undefined : first.authority?.[0]
    const folded = scope.space({
      spaceType: first.spaceType![0] as Nsid, authority: authority as Did | undefined, skey: first.skey?.[0] as never,
      collection: union('collection') as Nsid[], action: union('action') as never, manage: union('manage') as never,
    })
    const parts_ = all(members, self)
    if (!atoms(folded, self).every(a => parts_.some(g => holds(g, a)))) return undefined
    out.push(folded)
  }
  return out
}

type SpaceAction = 'read' | 'read_self' | 'create' | 'update' | 'delete'
/** An exact grant for one space. `self` is the acting account, written as the default authority. */
export function spaceScope(
  ref: { type: string; authority: string; key?: string }, self: string,
  grant: { action?: SpaceAction[]; collection?: string[]; manage?: ('create' | 'update' | 'delete')[] },
) {
  return scope.space({
    spaceType: ref.type as Nsid, skey: ref.key as never,
    authority: ref.authority === self ? undefined : ref.authority as Did | '*',
    collection: grant.collection as Nsid[] | undefined,
    // Always explicit: a scope without an action means all four.
    action: grant.action ?? ['read_self'], manage: grant.manage,
  })
}
/** One method at one service. */
export const rpcScope = (lxm: string, aud: string) => scope.rpc({ lxm: [lxm as Nsid], aud: aud as AtprotoAudience })
/** One method at one group host, addressed as the host's `#atgrp` service. */
export const hostScope = (lxm: string, hostDid: string) => rpcScope(lxm, groupHostAudience(hostDid))
