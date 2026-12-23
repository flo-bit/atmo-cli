#!/usr/bin/env bun
import { createReadStream } from 'node:fs'
import { accounts, context, execute, identity, login, logout, needs, permissions, use, type Options } from './auth'
import { Failure, describe, type Ctx } from './core'
import { registry, tools } from './tools'
import { version } from './package.json'

const usage = `Usage: atmo [--as HANDLE|DID] [--destructive] COMMAND
  --version
  login [HANDLE|DID] [--scope SCOPE]... [--for TOOL JSON]...   sign in; no handle opens the account picker
  accounts | use HANDLE|DID | permissions | logout [--forget] [--group GROUP]
  tools [TOOL] | scopes TOOL [JSON] | call TOOL [JSON] [--out FILE]
  create COLLECTION JSON | query NSID [JSON] [--proxy DID#service] | procedure NSID [JSON] [--proxy DID#service]
  upload FILE [--mime TYPE]
  mcp
JSON: inline, @FILE or - for stdin (8 MiB max).`
const message = (e: unknown) => describe(e)

/** Results with raw bytes become base64 `data` for JSON output. */
export function encode(value: unknown) {
  if (value && typeof value === 'object' && 'bytes' in value && value.bytes instanceof Uint8Array) {
    const { bytes, ...rest } = value
    return { ...rest, data: Buffer.from(bytes).toString('base64') }
  }
  return value
}

type Run = (tool: string, args: unknown, signal: AbortSignal) => Promise<unknown>
export async function serve(options: { run: Run; destructive?: boolean }) {
  const { Server } = await import('@modelcontextprotocol/sdk/server/index.js')
  const { StdioServerTransport } = await import('@modelcontextprotocol/sdk/server/stdio.js')
  const { ListToolsRequestSchema, CallToolRequestSchema } = await import('@modelcontextprotocol/sdk/types.js')
  const server = new Server({ name: 'atmo', version }, { capabilities: { tools: {} } })
  const list = tools(options.destructive)
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: list }))
  // Serialize approvals and refreshes against the keychain.
  let queue = Promise.resolve()
  server.setRequestHandler(CallToolRequestSchema, ({ params }, extra) => {
    // Waiting in the queue and running are bounded separately, so a slow call ahead cannot eat this one's time.
    const waiting = AbortSignal.any([extra.signal, AbortSignal.timeout(60_000)])
    let signal = waiting
    const task = queue.then(async () => {
      try {
        waiting.throwIfAborted()
        signal = AbortSignal.any([extra.signal, AbortSignal.timeout(55_000)])
        const value = encode(await options.run(params.name, params.arguments ?? {}, signal))
        const structuredContent = value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : { result: value }
        return { structuredContent, content: [{ type: 'text' as const, text: JSON.stringify(value) }] }
      } catch (e) {
        return { isError: true, content: [{ type: 'text' as const, text: signal.aborted ? 'Cancelled or timed out. Check the repository before retrying.' : message(e) }] }
      }
    })
    queue = task.then(() => {})
    return task
  })
  process.stdin.once('end', () => void server.close())
  await server.connect(new StdioServerTransport())
}

async function readInput(file: string | undefined, mib: number) {
  const chunks: Uint8Array[] = []
  let length = 0
  try {
    // Bun 1.3.14 on Linux can report an empty process.stdin for redirected files.
    for await (const chunk of file === undefined ? Bun.stdin.stream() : createReadStream(file)) {
      if ((length += chunk.length) > mib * 1024 ** 2) throw new Failure(`Input exceeds ${mib} MiB.`)
      chunks.push(chunk)
    }
  } catch (e) {
    if (e instanceof Failure) throw e
    throw new Failure('Cannot read input. Check the file or stdin.')
  }
  return Buffer.concat(chunks, length)
}

async function jsonInput(raw = '{}') {
  const data = raw === '-' || raw.startsWith('@') ? await readInput(raw === '-' ? undefined : raw.slice(1), 8) : raw
  if (typeof data === 'string' && Buffer.byteLength(data) > 8 * 1024 ** 2) throw new Failure('Input exceeds 8 MiB.')
  try { return JSON.parse(typeof data === 'string' ? data : new TextDecoder('utf-8', { fatal: true }).decode(data)) }
  catch { throw new Failure('Invalid JSON argument. Use inline JSON, @FILE or - for stdin.') }
}

/** The original `create`, `query` and `procedure` commands as tool calls. */
export async function command([cmd, nsid, ...rest]: string[]) {
  const raw = rest[0] === '--proxy' ? undefined : rest.shift()
  const [flag, service] = rest
  if (!nsid || rest.length && (flag !== '--proxy' || rest.length !== 2)) throw new Failure(usage)
  const data = await jsonInput(raw)
  if (cmd === 'query' && !rest.length) {
    if (nsid === 'com.atproto.repo.getRecord') return { tool: 'get_record', args: data }
    if (nsid === 'com.atproto.repo.listRecords') return { tool: 'list_records', args: data }
  }
  if (cmd === 'create' && raw && !rest.length) return { tool: 'create_record', args: { collection: nsid, record: data } }
  if (cmd === 'query') return { tool: 'xrpc_query', args: { nsid, service, params: data } }
  if (cmd === 'procedure') return { tool: 'xrpc_procedure', args: { nsid, service, input: data } }
  throw new Failure(usage)
}

/** Takes `--name value` (repeatable, `arity` values each) and bare `--flag`s out of `args`. */
export function flags(args: string[], spec: Record<string, number>) {
  const out: Record<string, string[][]> = {}
  for (let i = 0; i < args.length;) {
    const arity = args[i]!.startsWith('--') ? spec[args[i]!.slice(2)] : undefined
    if (arity === undefined) { i++; continue }
    const [name, ...values] = args.splice(i, arity + 1)
    if (values.length !== arity) throw new Failure(usage)
    ;(out[name!.slice(2)] ??= []).push(values)
  }
  return out
}

// Which flags each command takes. Any other flag is an error, never silently dropped.
const allowed: Record<string, string[]> = {
  login: ['scope', 'for'], logout: ['forget', 'group'], call: ['out', 'destructive'], scopes: ['destructive'], mcp: ['destructive'],
  upload: ['mime'], create: [], query: ['proxy'], procedure: ['proxy'], accounts: [], use: [], permissions: [], tools: [],
}

export async function main(argv: string[], makeContext = context) {
  if (argv.length === 1 && argv[0] === '--version') return console.log(version)
  const f = flags(argv, { as: 1, destructive: 0, scope: 1, for: 2, out: 1, mime: 1, forget: 0, group: 1 })
  const [cmd, ...args] = argv
  if (!cmd || !Object.hasOwn(allowed, cmd)) throw new Failure(usage)
  const stray = [...Object.keys(f).filter(k => k !== 'as' && !allowed[cmd]!.includes(k)), ...args.filter(a => a.startsWith('--') && a !== '--proxy')]
  if (stray.length) throw new Failure(`${cmd} does not take --${stray[0]!.replace(/^--/, '')}. To act as a group, pass "asGroup" in the tool's JSON.`)
  const as = f.as?.[0]?.[0] ?? process.env.ATMO_AS ?? process.env.ATP_AS
  const ctx: Ctx = makeContext({ destructive: !!f.destructive, terminal: cmd !== 'mcp' && process.stderr.isTTY === true })
  const base: Options = { as, direct: true, interactive: true }
  const print = (value: unknown) => console.log(JSON.stringify(value))
  const run = async (tool: string, input: unknown) => {
    const value = await execute(ctx, tool, input, base)
    const out = f.out?.[0]?.[0]
    if (out && value && typeof value === 'object' && 'bytes' in value && value.bytes instanceof Uint8Array) {
      const { bytes, ...rest } = value
      await Bun.write(out, bytes)
      return print({ ...rest, file: out })
    }
    print(encode(value))
  }
  const tool = (name: string) => { if (!Object.hasOwn(registry, name)) throw new Failure('Unknown tool. Run atmo tools.'); return name }
  if (cmd === 'login' && args.length <= 1) {
    const extra = (f.scope ?? []).map(([s]) => s!)
    const wanted: [string, unknown][] = []
    const requests = f.for ?? []
    if (requests.filter(([, json]) => json === '-').length > 1) throw new Failure('Use stdin only once.')
    for (const [name, json] of requests) wanted.push([tool(name!), await jsonInput(json)])
    // `--for TOOL JSON` asks up front for what a later call needs, worked out for the account that
    // signs in. Acting as a group is approved at the group's own host, on first use.
    return console.log(await login(ctx, args[0] ?? as, async did => {
      const scopes = [...extra]
      for (const [name, input] of wanted) {
        const need = await needs(ctx, name, input, did)
        if (need.as) throw new Failure('--for cannot pre-approve acting as a group. That is approved at the group host on first use.')
        scopes.push(...need.scopes)
      }
      return scopes
    }))
  }
  if (cmd === 'accounts' && !args.length) return print(await accounts(ctx))
  if (cmd === 'use' && args.length === 1) return console.log(await use(ctx, args[0]!))
  if (cmd === 'permissions' && !args.length) return print(await permissions(ctx, as))
  if (cmd === 'logout' && !args.length) return console.log(await logout(ctx, as, !!f.forget, f.group?.[0]?.[0]))
  if (cmd === 'tools' && !args.length) return console.log(tools(true).map(t => `${t.name}${t.annotations.destructiveHint ? ' (destructive)' : ''}\n  ${t.description}`).join('\n'))
  if (cmd === 'tools' && args.length === 1) return print(tools(true).find(t => t.name === tool(args[0]!)))
  if (cmd === 'scopes' && args.length >= 1 && args.length <= 2) return print(await needs(ctx, tool(args[0]!), await jsonInput(args[1]), await identity(ctx, as)))
  if (cmd === 'call' && args.length >= 1 && args.length <= 2) return run(tool(args[0]!), await jsonInput(args[1]))
  if (cmd === 'upload' && args.length === 1) {
    const file = args[0]!
    const mimeType = f.mime?.[0]?.[0] ?? (Bun.file(file).type.split(';')[0] || 'application/octet-stream')
    return run('upload_blob', { mimeType, data: (await readInput(file === '-' ? undefined : file, 5)).toString('base64') })
  }
  if (cmd === 'mcp' && !args.length) {
    // The identity is a signed-in account, verified now and fixed for the life of the server:
    // nothing a client sends, and no later `atmo use`, can change it.
    const did = await identity(ctx, as)
    const pinned: Ctx = { ...ctx, pinned: [did] }
    return serve({ destructive: !!f.destructive, run: (name, input, signal) => execute(pinned, name, input, { as: did, signal }) })
  }
  if (!['create', 'query', 'procedure'].includes(cmd)) throw new Failure(usage)
  const { tool: name, args: input } = await command(argv)
  await run(name, input)
}

if (import.meta.main) main(Bun.argv.slice(2)).catch(e => {
  console.error(message(e))
  process.exitCode = 1
})
