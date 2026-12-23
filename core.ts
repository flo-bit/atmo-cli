// Shared types and small primitives for the SDK, CLI and MCP server.
import { AsyncLocalStorage } from 'node:async_hooks'
import type { ActorResolver, DidDocumentResolver, HandleResolver } from '@atcute/identity-resolver'
import type { LexiconDoc } from '@atcute/lexicon-doc'
import { isActorIdentifier, isCid, isDid, isNsid, isRecordKey, type Did, type Nsid } from '@atcute/lexicons/syntax'
import { isSessionInvalidError, OAuthCallbackError, OAuthResolverError, OAuthResponseError, type StoredSession } from '@atcute/oauth-node-client'
import { isGroupsError, type Groups } from '@atmo-dev/groups'
import { parseSpaceUri } from '@atmo-dev/groups/ids'
import { z } from 'zod'

export class Failure extends Error {}

/** The cancellation signal of the call in progress, for network code that is not handed one. */
export const current = new AsyncLocalStorage<AbortSignal>()

export interface Vault {
  get(options: { service: string; name: string }): Promise<string | null>
  set(options: { service: string; name: string; value: string }): Promise<void>
  delete(options: { service: string; name: string }): Promise<boolean>
}

/** A remembered account. Nothing here is secret. `avatar` is a blob CID in the account's own repository. */
export interface Account { did: Did; handle?: string; displayName?: string; avatar?: string }

/** An authenticated account for one operation. `handle` sends to that account's own server. */
export interface Session {
  did: Did
  /** The scope the server granted. */
  scope: string
  handle(pathname: string, init?: RequestInit): Promise<Response>
}

export type Raw = Pick<Session, 'did' | 'handle'>
/** What atcute's OAuthClient gives us, so tests can replace it. */
export interface OAuth extends Disposable {
  authorize(options: { target: { type: 'account'; identifier: Did }; redirectUri: string; signal?: AbortSignal }): Promise<{ url: URL; stateId: string }>
  callback(params: URLSearchParams, options: { expectedState: string; signal?: AbortSignal }): Promise<{ session: Raw }>
  restore(id: string, options?: { signal?: AbortSignal; refresh?: boolean }): Promise<Raw>
  revoke(id: string, options?: { signal?: AbortSignal }): Promise<void>
  /** The `member` a group host named in its latest token response: who approved the session. */
  member(): string | undefined
}
export interface SessionStore {
  get(id: string): Promise<StoredSession | undefined>
  set(id: string, value: StoredSession): Promise<void>
  delete(id: string): Promise<void>
  clear(): Promise<void>
}

export interface Actors extends ActorResolver {
  handleResolver: HandleResolver
  didDocumentResolver: DidDocumentResolver
}

/** Everything environment-specific. `context()` in auth.ts builds the real one. */
export interface Ctx {
  vault: Vault
  lockPath?: string
  /** Outbound requests to servers named by identities: public HTTPS only. */
  fetch: typeof fetch
  actors: Actors
  lexicons: { resolve(nsid: Nsid, signal: AbortSignal): Promise<LexiconDoc> }
  groups: Groups
  /** An OAuth client whose one session is stored under `id`. */
  connect(store: SessionStore, scope: string[], id: string): OAuth
  /**
   * Optional online handle suggestions for the picker, from a named third party. Used only after
   * the person turns it on in the picker, which shows `provider` first. Public data, no credentials.
   */
  search?: { provider: string; find(q: string, signal: AbortSignal): Promise<Account[]> }
  /** Opens the system browser. */
  open(url: string, signal: AbortSignal): Promise<void>
  /** Identities this process may act as. Unset: any signed-in account. */
  pinned?: Did[]
  /** Enables tools that end a membership or take access away. Record deletes stay disabled. */
  destructive?: boolean
}

export interface Env {
  ctx: Ctx
  signal: AbortSignal
  /** CLI and SDK: generic XRPC without a service goes to the account's own server. */
  direct: boolean
  /** The acting account. Throws when nobody is signed in. */
  me(): Promise<Did>
}

/** `scopes` undefined: no account and no credentials are used at all. */
export interface Plan {
  /** Act as this group instead of the caller's own account. Verified again before any session is used. */
  as?: Did
  scopes?: string[]
  run(session: Session | undefined, signal: AbortSignal): Promise<unknown>
}
export type Kind = 'read' | 'write' | 'destructive'
export interface Def<S extends z.ZodType = z.ZodType> {
  description: string
  kind: Kind
  schema: S
  /** A looser input for the CLI and SDK. */
  direct?: z.ZodType
  plan(args: z.output<S>, env: Env): Plan | Promise<Plan>
}
export const def = <S extends z.ZodType>(d: Def<S>) => d

export const nsid = z.string().refine(isNsid, 'an NSID')
export const rkey = z.string().refine(isRecordKey, 'a record key')
export const did = z.string().refine(isDid, 'a DID')
export const actor = z.string().refine(isActorIdentifier, 'a handle or DID')
export const cid = z.string().refine(isCid, 'a CID')
export const record = z.record(z.string(), z.unknown())
export const space = z.string().refine(s => parseSpaceUri(s) !== null, 'at:space/DID/TYPE/KEY')
export const limit = z.int().min(1).max(100).optional()
export const cursor = z.string().max(2048).optional()
export const maxBytes = z.int().min(1).max(50 * 1024 ** 2).optional()

export function path(method: string, query?: Record<string, unknown>) {
  const search = new URLSearchParams()
  for (const [k, v] of Object.entries(query ?? {})) {
    for (const item of Array.isArray(v) ? v : [v]) if (item !== undefined) search.append(k, String(item))
  }
  return `/xrpc/${method}` + (search.size ? `?${search}` : '')
}

export async function bytes(response: Response, max: number) {
  const chunks: Uint8Array[] = []
  let length = 0
  if (response.body) for await (const chunk of response.body) {
    if ((length += chunk.length) > max) {
      await response.body.cancel().catch(() => {})
      throw new Failure(max === 1024 ** 2 ? 'Response exceeds 1 MiB.' : `Response exceeds ${max} bytes.`)
    }
    chunks.push(chunk)
  }
  return new Uint8Array(Buffer.concat(chunks))
}

const sensitive = /^(?:(?:access|refresh|id|auth|bearer|session|service|csrf)?[_-]?(?:token|jwt)|(?:app[_-]?)?password|(?:client[_-]?)?secret|authorization|credentials?|(?:api|private)[_-]?key|(?:set-)?cookie)$/i

/** Reads a JSON answer of at most 1 MiB. `redact`: for answers from arbitrary services. */
export async function result(response: Response, redact = false) {
  if (!response.ok) {
    // Only the protocol's error name is kept, never a server's message.
    const name = await bytes(response, 65536).then(b => JSON.parse(Buffer.from(b).toString()).error).catch(() => undefined)
    throw new Failure(`XRPC failed: HTTP ${response.status}${typeof name === 'string' && /^\w{1,64}$/.test(name) ? ` ${name}` : ''}.`)
  }
  const json = Buffer.from(await bytes(response, 1024 ** 2)).toString() || '{}'
  if (!redact) return JSON.parse(json)
  let redacted = false
  const data = JSON.parse(json, (field, value) => {
    if (!sensitive.test(field)) return value
    redacted = true
    return '[redacted]'
  })
  return redacted ? { redacted, result: data } : data
}

/** One JSON XRPC call through a session. */
export async function xrpc(session: Session, method: string, request: { params?: Record<string, unknown>; body?: unknown } = {}) {
  const post = request.body !== undefined
  return result(await session.handle(path(method, request.params), {
    method: post ? 'POST' : 'GET',
    ...(post && { headers: { 'content-type': 'application/json' }, body: JSON.stringify(request.body) }),
  }))
}

export const need = (session: Session | undefined) => {
  if (!session) throw new Failure('Run atmo login HANDLE|DID first.')
  return session
}

/** A message that is safe to show or log: never a server's own text, a token or a record. */
export function describe(e: unknown) {
  if (e instanceof Failure) return e.message
  if (e instanceof Error && ['AbortError', 'TimeoutError'].includes(e.name)) return 'Timed out or cancelled. Check the repository before retrying.'
  // atcute also treats client refusals as terminal, even during the very first sign-in.
  if (e instanceof OAuthResponseError && (e.error === 'invalid_client' || e.error === 'unauthorized_client')) return `Sign-in failed: ${e.error}.`
  if (isSessionInvalidError(e)) return 'Session expired or revoked. Run atmo login HANDLE|DID again.'
  if (e instanceof OAuthCallbackError || e instanceof OAuthResponseError) {
    // Never echo arbitrary server text, even when it looks like an error code.
    const known = ['access_denied', 'invalid_scope', 'invalid_request', 'unsupported_response_type', 'server_error', 'temporarily_unavailable', 'interaction_required', 'login_required', 'consent_required']
    return known.includes(e.error) ? `Sign-in failed: ${e.error}.` : 'Sign-in failed. Check the account and requested permissions.'
  }
  if (e instanceof OAuthResolverError) return 'Cannot resolve the sign-in server for this account.'
  if (isGroupsError(e)) {
    const hint = e.kind === 'reauthorize' ? ' Permission missing or session ended. Log in again; for a group, its host may withhold what your roles do not allow (atmo logout --group GROUP asks again).'
      : e.kind === 'not-a-group-host' ? ' Not a group host.' : ''
    return `Request ${e.kind}${e.reason ? `: ${e.reason}` : ''}${e.status ? ` (HTTP ${e.status}${e.error ? ` ${e.error}` : ''})` : ''}.${hint}`
  }
  return 'Request failed. Check your connection and unlock the OS keychain, or log in again.'
}
