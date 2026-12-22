#!/usr/bin/env bun
import { active, execute } from './auth'
import { Failure, tools } from './tools'

const usage = 'Usage: atp login HANDLE|DID, atp create COLLECTION JSON, atp query|procedure NSID [JSON] [--proxy DID#service], atp mcp'
const message = (e: unknown) => e instanceof Failure ? e.message : 'Request failed. Check JSON, browser and keychain, or log in again.'

export async function serve(did: string, run = execute) {
  const { Server } = await import('@modelcontextprotocol/sdk/server/index.js')
  const { StdioServerTransport } = await import('@modelcontextprotocol/sdk/server/stdio.js')
  const { ListToolsRequestSchema, CallToolRequestSchema } = await import('@modelcontextprotocol/sdk/types.js')
  const server = new Server({ name: 'atp', version: '0.1.0' }, { capabilities: { tools: {} } })
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools }))
  // Serialize approvals and refreshes against the single active keychain entry.
  let queue = Promise.resolve()
  server.setRequestHandler(CallToolRequestSchema, ({ params }) => {
    const task = queue.then(async () => {
      try {
        const value = await run(did, params.name, params.arguments ?? {})
        const structuredContent = value && typeof value === 'object' && !Array.isArray(value) ? value : { result: value }
        return { structuredContent, content: [{ type: 'text' as const, text: JSON.stringify(value) }] }
      } catch (e) {
        return { isError: true, content: [{ type: 'text' as const, text: message(e) }] }
      }
    })
    queue = task.then(() => {})
    return task
  })
  await server.connect(new StdioServerTransport())
}

export function command([cmd, nsid, ...rest]: string[]) {
  const raw = rest[0] === '--proxy' ? undefined : rest.shift()
  const [flag, service] = rest
  if (!nsid || rest.length && (flag !== '--proxy' || rest.length !== 2)) throw new Failure(usage)
  const data = JSON.parse(raw ?? '{}')
  if (cmd === 'query' && !rest.length) {
    if (nsid === 'com.atproto.repo.getRecord') return { tool: 'get_record', args: data }
    if (nsid === 'com.atproto.repo.listRecords') return { tool: 'list_records', args: data }
  }
  if (cmd === 'create' && raw && !rest.length) return { tool: 'create_record', args: { collection: nsid, record: data } }
  if (cmd === 'query') return { tool: 'xrpc_query', args: { nsid, service, params: data } }
  if (cmd === 'procedure') return { tool: 'xrpc_procedure', args: { nsid, service, input: data } }
  throw new Failure(usage)
}

async function main(args: string[]) {
  if (args[0] === 'login' && args.length === 2) return console.log(await execute(args[1]))
  if (args[0] === 'mcp' && args.length === 1) return serve((await active()).tokenSet.sub)
  const { tool, args: input } = command(args)
  console.log(JSON.stringify(await execute((await active()).tokenSet.sub, tool, input, true)))
}

if (import.meta.main) main(Bun.argv.slice(2)).catch(e => {
  console.error(message(e))
  process.exitCode = 1
})
