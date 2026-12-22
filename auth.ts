import {
  CompositeDidDocumentResolver, CompositeHandleResolver, LocalActorResolver,
  PlcDidDocumentResolver, WebDidDocumentResolver, WellKnownHandleResolver,
} from '@atcute/identity-resolver'
import { NodeDnsHandleResolver } from '@atcute/identity-resolver-node'
import { isActorIdentifier, isDid, type ActorIdentifier } from '@atcute/lexicons/syntax'
import { MemoryStore, OAuthClient, type StoredSession, type StoredState } from '@atcute/oauth-node-client'
import { Failure, operation, result } from './tools'

const key = { service: 'atp-cli', name: 'oauth-session' }
export async function active(vault = Bun.secrets): Promise<StoredSession> {
  const json = await vault.get(key)
  if (!json) throw new Failure('Run atp login HANDLE|DID first.')
  return JSON.parse(json)
}

export function plan(identifier: ActorIdentifier, saved?: StoredSession, needed: string[] = [], vault = Bun.secrets) {
  if (saved && saved.tokenSet.sub !== identifier) throw new Failure('Account changed. Restart MCP.')
  const current = saved?.tokenSet.scope.split(' ') ?? []
  const grants = [...new Set(['atproto', ...current, ...needed])]
  const authorize = grants.some(s => !current.includes(s))
  // Persist rotation as well as login, including the loopback client ID and DPoP key.
  const sessions = {
    get(id: string) { return saved?.tokenSet.sub === id ? saved : undefined },
    async set(id: string, value: StoredSession) {
      if (id !== value.tokenSet.sub || (isDid(identifier) && identifier !== id)) throw new Failure('Account mismatch.')
      const granted = value.tokenSet.scope.split(' ')
      if (granted.length !== grants.length || !grants.every(s => granted.includes(s))) throw new Failure('Unexpected permission grant.')
      await vault.set({ ...key, value: JSON.stringify(value) })
      saved = value
    },
    async delete(id: string) { if (id === saved?.tokenSet.sub) await sessions.clear() },
    async clear() { await vault.delete(key); saved = undefined },
  }
  return { authorize, sessions, scope: grants.slice(1) }
}

async function consent(oauth: OAuthClient, identifier: ActorIdentifier) {
  const callback = Promise.withResolvers<URLSearchParams>()
  using server = Bun.serve({ hostname: '127.0.0.1', port: 0, development: false, fetch(req) {
    const url = new URL(req.url)
    if (url.pathname !== '/callback' || !url.searchParams.has('state')) return new Response(null, { status: 404 })
    callback.resolve(url.searchParams)
    return new Response('Return to the terminal.', { headers: { 'cache-control': 'no-store' } })
  } })
  const { url } = await oauth.authorize({
    target: { type: 'account', identifier }, redirectUri: `http://127.0.0.1:${server.port}/callback`,
  })
  console.error('Authorize in your browser.')
  const opener = process.platform === 'darwin' ? 'open' : 'xdg-open'
  if (await Bun.spawn([opener, url.href], { stdout: 'ignore', stderr: 'ignore' }).exited) throw new Failure('Cannot open browser.')
  const timer = setTimeout(() => callback.reject(new Failure('Login timed out.')), 300_000)
  try { return (await oauth.callback(await callback.promise)).session }
  finally { clearTimeout(timer) }
}

export async function execute(identifier: string, tool?: string, args?: unknown, direct = false) {
  if (!isActorIdentifier(identifier)) throw new Failure('Invalid handle or DID.')
  const call = tool !== undefined ? operation(tool, args, identifier, direct) : undefined
  const { authorize, sessions, scope } = plan(identifier, call && await active(), call?.permissions)
  using oauth = new OAuthClient({
    metadata: { redirect_uris: ['http://127.0.0.1/callback'], scope },
    actorResolver: new LocalActorResolver({
      handleResolver: new CompositeHandleResolver({ methods: { dns: new NodeDnsHandleResolver(), http: new WellKnownHandleResolver() } }),
      didDocumentResolver: new CompositeDidDocumentResolver({ methods: { plc: new PlcDidDocumentResolver(), web: new WebDidDocumentResolver() } }),
    }),
    stores: { sessions, states: new MemoryStore<string, StoredState>({ maxSize: 1 }) },
  })
  const session = authorize ? await consent(oauth, identifier) : await oauth.restore(identifier)
  if (!call) return session.did
  if (identifier !== session.did) throw new Failure('Account mismatch.')
  return result(await session.handle(call.url, call.init))
}
