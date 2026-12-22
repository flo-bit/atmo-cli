# atp

A tiny CLI and local MCP server for interacting with the Atmosphere using standard atproto OAuth and XRPC.

Inspired by Nick Gerakines' [Don't Build Another atproto MCP](https://ngerakines.leaflet.pub/3n57hezrglk2z) and his [proposal for PDS-native MCP tools](https://discourse.atmosphere.community/t/1629).

How much of Nick's proposal can we implement on your machine without changing the server that hosts your account (your PDS)?

Turns out, quite a lot. You get eight MCP tools and a CLI that share a login and request permissions as needed. No app passwords, hosted client metadata or second OAuth issuer.

## How it works

Based on [atcute's public client example](https://github.com/mary-ext/atcute/tree/trunk/packages/oauth/node-client-public-example), `atp` uses the [localhost OAuth exception](https://atproto.com/specs/oauth#localhost-client-development). Instead of fetching a metadata file from a website, the authorization server reads the requested scopes and callback URL from the client ID. Support for this development feature is optional.

Login starts with just `atproto`. The first time you create a like, for example, `atp` opens your browser to request permission to create likes, not to publish posts or delete anything. Changing the scopes changes the client ID, so this is a new authorization, not an upgrade to the original grant.

## Usage

Requires Bun 1.3, a local browser (`open` or `xdg-open`) and an unlocked OS keychain supported by `Bun.secrets`.

```sh
bun install --frozen-lockfile
alias atp="$PWD/atp.ts"
atp login alice.example                 # or a DID
atp query com.atproto.repo.listRecords '{"collection":"app.bsky.feed.post","limit":5}'
atp query app.bsky.actor.getProfile '{"actor":"alice.example"}' --proxy 'did:web:api.bsky.app#bsky_appview'
# These examples write real data if approved:
atp create app.example.note '{"text":"hello"}'
atp procedure app.example.note.publish '{"text":"hello"}' --proxy 'did:web:app.example#app'
```

Queries take a JSON object of scalars or arrays; procedures take a JSON body. Without `--proxy`, CLI XRPC targets the PDS with existing grants. The CLI sets `$type` from the collection. Use `create` for creates and the dedicated MCP tools for other repository writes. Avoid secrets in arguments, which can enter shell history.

## MCP

Log in yourself first. Configure a trusted local client with absolute paths (`which bun` and `pwd`):

```json
{
  "mcpServers": {
    "atp": {
      "command": "/absolute/path/to/bun",
      "args": ["/absolute/path/to/atp.ts", "mcp"]
    }
  }
}
```

`atp mcp` pins the active DID at startup. It exposes `get_record`, `list_records`, `create_record`, `put_record`, `apply_writes`, `upload_blob`, `xrpc_query` and `xrpc_procedure` with the inputs from [Part 1 of Nick's proposal](https://discourse.atmosphere.community/t/1629). Batches use standard `com.atproto.repo.applyWrites#create` or `#update` writes. Deletes are disabled. XRPC needs `service` (`did:…#fragment`) and `nsid`, plus optional `params` and procedure `input`. The three identity lookups run on the PDS. Blobs are base64, up to 5 MiB. JSON results are limited to 1 MiB and sensitive field names are stripped recursively.

## How this differs from Nick's proposal

Nick's design lets a remote MCP client connect directly to your PDS. Here, a trusted MCP client starts `atp` on your machine over stdio. That lets us use existing PDS APIs, but puts the local process in charge of storing your OAuth session and sharing it across tools.

- This is not a conforming PDS endpoint. It uses ordinary `atproto` loopback OAuth, not an MCP issuer, bearer tokens or HTTP challenges. The local process holds credentials. There are no independent per-agent grants, passkey guarantees, scope timers or immediate revocation guarantees.
- Login replaces the active keychain item (`atp-cli` / `oauth-session`). Missing permissions open browser consent for the existing scopes plus the precise collection/action, MIME type or method/service. Atcute checks the resolved DID and retains the original client ID for refresh. Grant strings must match exactly, not just imply the requested rights. If refresh fails, log in again. Stop MCP before switching accounts; don't run multiple processes against one session concurrently.
- Trust the client with **all** existing grants. Require tool confirmation, especially for writes. Browser consent grants reusable rights, not approval of individual payloads. Method and field filters block known sensitive namespaces and credential names but cannot infer arbitrary third-party behavior or detect secrets in free text. Use only trusted services. Binary XRPC responses, arbitrary PDS permission inference and Spaces are unsupported.

Offline checks: `bun run check` and `bun test`. Tests mock the vault and MCP backend, not a live PDS or browser login.
