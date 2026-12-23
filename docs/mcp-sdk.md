# MCP and SDK

## MCP

Log in yourself first. Configure a trusted local client with the absolute path from `command -v atmo` (or `dist/atmo` in a source build).

**Migrating from `atp.ts`?** Replace `bun /path/to/atp.ts mcp` with `atmo mcp`, keep any `--as` selection and restart the client. The same keychain items are used, but macOS may prompt for access by the new executable.

```json
{
  "mcpServers": {
    "atmo": {
      "command": "/absolute/path/to/atmo",
      "args": ["--as", "alice.example", "mcp"]
    }
  }
}
```

- The server pins one signed-in account at startup (`--as`, else the default at that moment), as a verified DID. It refuses to start for an account that is not signed in. No tool argument can change the pin, and `atmo use` elsewhere does not affect a running server. Run one server per identity.
- Destructive tools are absent unless you start it with `--destructive`. Tools carry read-only and destructive hints so a client can confirm writes.
- Calls run one at a time. Each may wait up to 60 seconds for its turn, then has 55 seconds including browser consent. Cancelling stops pending work but cannot undo a request already sent. Verify before retrying.

## SDK

Use Bun and the source checkout for the SDK. `@atmo-dev/cli` is the private package name, not a published npm install. The executable does not include an importable SDK. SDK instances in one process queue operations one at a time, including calls submitted with `Promise.all`. Each page or batch is a separate operation. Other processes can still report a busy keychain lock after two seconds.

```ts
import { createAtmo, describe } from './sdk'

const atmo = createAtmo({ as: 'alice.example' })          // resolved once, then pinned to that DID
await atmo.authorize([['create_record', { collection: 'app.example.note', record: {} }]])  // one consent up front
await atmo.createMany({ collection: 'app.example.note' }, records)   // atomic batches of 200
for await (const r of atmo.paginate('list_records', { collection: 'app.example.note' })) console.log(r.uri)
await atmo.tool.space_create_record({ space, collection: 'app.example.post', record: { text: 'hi' }, asGroup })

// Typed atcute client for anything else: one method at one service per call.
const appview = atmo.client({ proxy: 'did:web:api.bsky.app#bsky_appview' })
```

`atmo.tool.<name>(args)` runs any tool, `atmo.scopes(tool, args)` says what it needs, `describe(error)` gives a message that is safe to log. The identity is resolved and verified on first use and never changes afterwards, whatever `atmo use` does meanwhile. `createMany` writes publicly only when `space` is left out; a `space` or `asGroup` that is present but invalid (including `''` or `null`) is an error. It stops at the first failed batch and reports `written` (acknowledged batches) and `uncertain` (the failed batch). `client()` is for other services' methods: it refuses deletes, credential methods, and the repository, space and group methods the tools own, in every mode. See [`examples/`](../examples) and the agent skill in [`skills/atmo/SKILL.md`](../skills/atmo/SKILL.md).
