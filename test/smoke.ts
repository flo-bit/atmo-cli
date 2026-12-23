import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { version } from '../package.json'

const dir = mkdtempSync(`${tmpdir()}/atmo-smoke-`)
const binary = resolve('dist/atmo')
const env = { HOME: dir, PATH: '/usr/bin:/bin' }
function run(...args: string[]) {
  const p = Bun.spawnSync([binary, ...args], { cwd: dir, env, timeout: 10_000 })
  assert.equal(p.exitCode, 0, p.stderr.toString())
  return p.stdout.toString().trim()
}

try {
  assert.equal(run('--version'), version)
  assert.equal(JSON.parse(run('tools', 'tid')).name, 'tid')
  assert.match(JSON.parse(run('call', 'tid')).tid, /^[a-z2-7]{13}$/)

  await Bun.write(`${dir}/args.json`, '{}')
  assert.match(JSON.parse(run('call', 'tid', '@args.json')).tid, /^[a-z2-7]{13}$/)
  const stdin = Bun.spawnSync([binary, 'call', 'tid', '-'], { cwd: dir, env, stdin: Buffer.from('{}'), timeout: 10_000 })
  assert.equal(stdin.exitCode, 0, stdin.stderr.toString())
  assert.match(JSON.parse(stdin.stdout.toString()).tid, /^[a-z2-7]{13}$/)

  // Use the same CLI and transport with an in-memory account, not the native credential store.
  const command = `${dir}/mock-atmo`
  const build = Bun.spawnSync([process.execPath, 'build', '--compile', '--no-compile-autoload-dotenv', '--no-compile-autoload-bunfig', 'test/mcp-fixture.ts', '--outfile', command])
  assert.equal(build.exitCode, 0, build.stderr.toString())
  const client = new Client({ name: 'smoke', version })
  try {
    await client.connect(new StdioClientTransport({ command, args: ['--as', 'alice.test', 'mcp'], cwd: dir, env }), { timeout: 10_000 })
    assert.deepEqual(client.getServerVersion(), { name: 'atmo', version })
    assert((await client.listTools()).tools.some(t => t.name === 'tid'))
    const result = await client.callTool({ name: 'tid', arguments: {} })
    assert.match(JSON.stringify(result.structuredContent), /"tid":"[a-z2-7]{13}"/)
  } finally {
    await client.close()
  }
  console.log(`atmo ${version}: standalone CLI and compiled mock MCP passed`)
} finally {
  rmSync(dir, { recursive: true, force: true })
}
