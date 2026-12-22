import { isActorIdentifier, isDid, isNsid, isRecordKey, type AtprotoAudience, type Nsid } from '@atcute/lexicons/syntax'
import { scope } from '@atcute/oauth-node-client'
import { z } from 'zod'

export class Failure extends Error {}
const nsid = z.string().refine(isNsid) as z.ZodType<Nsid>
const collection = nsid
const rkey = z.string().refine(isRecordKey)
const repo = z.string().refine(isActorIdentifier).optional()
const record = z.record(z.string(), z.unknown())
const scalar = z.union([z.string(), z.number(), z.boolean()])
const params = z.record(z.string(), z.union([scalar, z.array(scalar)])).optional()
const service = z.string().regex(/^did:(web|plc):[^#]+#[\w.-]+$/).refine(s => isDid(s.split('#')[0]))
const write = z.discriminatedUnion('$type', [
  z.strictObject({ $type: z.literal('com.atproto.repo.applyWrites#create'), collection, rkey: rkey.optional(), value: record }),
  z.strictObject({ $type: z.literal('com.atproto.repo.applyWrites#update'), collection, rkey, value: record }),
])
const query = z.strictObject({ nsid, service, params })
const procedure = query.extend({ input: record.optional() })
const schemas = {
  get_record: z.strictObject({ collection, rkey, repo, cid: z.string().optional() }),
  list_records: z.strictObject({ collection, repo, limit: z.int().min(1).max(100).optional(), cursor: z.string().optional(), reverse: z.boolean().optional() }),
  create_record: z.strictObject({ collection, record, rkey: rkey.optional() }),
  put_record: z.strictObject({ collection, record, rkey }),
  apply_writes: z.strictObject({ writes: z.array(write).min(1).max(200) }),
  upload_blob: z.strictObject({ mimeType: z.string().regex(/^[a-z0-9][a-z0-9.+-]*\/[a-z0-9][a-z0-9.+-]*$/), data: z.base64().max(6990508) }),
  xrpc_query: query,
  xrpc_procedure: procedure,
}
export const tools = Object.entries(schemas).map(([name, schema]) => ({ name, inputSchema: z.toJSONSchema(schema) }))

const blockedNamespace = /^(com\.atproto\.(repo|server|identity|admin|temp|sync|moderation)\.|tools\.ozone\.)|(^|\.)(chats?|spaces?|groups?|identity|repo|temp)\./i
const sensitiveMethod = /admin|account|credential|password|token|session|secret|auth(?!or)|authoriz|invitecode|apikey|privatekey|signingkey|jwt/i

export function operation(name: string, args: unknown, did: string, direct = false) {
  if (!Object.hasOwn(schemas, name)) throw new Failure('Unknown tool.')
  const schema = direct && name === 'xrpc_query' ? query.partial({ service: true }) :
    direct && name === 'xrpc_procedure' ? procedure.partial({ service: true }) : schemas[name as keyof typeof schemas]
  const parsed = schema.safeParse(args)
  if (!parsed.success) throw new Failure('Invalid arguments. Check the tool schema. Deletes are disabled.')
  const a = parsed.data
  const headers = new Headers()
  const permissions: string[] = []
  const path = (method: string, query?: Record<string, unknown>) => {
    const search = new URLSearchParams()
    for (const [k, v] of Object.entries(query ?? {})) {
      for (const item of Array.isArray(v) ? v : [v]) search.append(k, String(item))
    }
    return `/xrpc/${method}` + (search.size ? `?${search}` : '')
  }
  let url: string
  let body: BodyInit | undefined
  const grant = (collection: Nsid, action: 'create' | 'update') => {
    permissions.push(scope.repo({ collection: [collection], action: [action] }))
  }
  if ('nsid' in a) {
    const lookup = /^com\.atproto\.identity\.resolve(Handle|Did|Identity)$/.test(a.nsid) && name === 'xrpc_query'
    if (!lookup) {
      // Neither a credential endpoint nor a repository method may sneak through the generic tools.
      if (blockedNamespace.test(a.nsid) || sensitiveMethod.test(a.nsid))
        throw new Failure('Method blocked.')
      if (a.service) {
        if (/#atproto_pds$/i.test(a.service)) throw new Failure('PDS proxy blocked.')
        permissions.push(scope.rpc({ lxm: [a.nsid], aud: a.service as AtprotoAudience }))
        headers.set('atproto-proxy', a.service)
      }
    }
    url = path(a.nsid, a.params)
    if (name === 'xrpc_procedure') body = JSON.stringify('input' in a ? a.input ?? {} : {})
  } else if ('data' in a) {
    body = Buffer.from(a.data, 'base64')
    if (body.byteLength > 5 * 1024 ** 2) throw new Failure('Blob exceeds 5 MiB.')
    headers.set('content-type', a.mimeType)
    permissions.push(scope.blob({ accept: [a.mimeType] }))
    url = path('com.atproto.repo.uploadBlob')
  } else if ('writes' in a) {
    url = path('com.atproto.repo.applyWrites')
    const writes = a.writes.map(w => {
      grant(w.collection, w.$type.endsWith('#create') ? 'create' : 'update')
      return { ...w, value: { ...w.value, $type: w.collection } }
    })
    body = JSON.stringify({ repo: did, writes })
  } else if ('record' in a) {
    const create = name === 'create_record'
    grant(a.collection, create ? 'create' : 'update')
    url = path(`com.atproto.repo.${create ? 'create' : 'put'}Record`)
    body = JSON.stringify({ ...a, repo: did, record: { ...a.record, $type: a.collection } })
  } else {
    url = path(`com.atproto.repo.${name === 'get_record' ? 'getRecord' : 'listRecords'}`, { repo: did, ...a })
  }
  if (typeof body === 'string') headers.set('content-type', 'application/json')
  const init: RequestInit = { method: body === undefined ? 'GET' : 'POST', headers, body, redirect: 'error' }
  return { url, init, permissions: [...new Set(permissions)] }
}

export async function result(response: Response) {
  if (!response.ok) throw new Failure(`XRPC failed: HTTP ${response.status}`)
  const chunks: Uint8Array[] = []
  let length = 0
  if (response.body) for await (const chunk of response.body) {
    if ((length += chunk.length) > 1024 ** 2) throw new Failure('Response exceeds 1 MiB.')
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString() || '{}', (field, value) =>
    /token|password|secret|authorization|credential|jwt|api.?key|private.?key|cookie/i.test(field) ? undefined : value)
}
