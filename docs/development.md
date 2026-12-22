# Development and verification

```sh
bun run check   # typecheck
bun test        # offline tests
bun run build   # native executable in dist/atmo
bun run smoke   # check that executable and a separately compiled offline MCP fixture
bun run bundle  # optional Bun JS bundles of the CLI and SDK in dist/
```

Tests run against an in-memory world (`test/world.ts`): keychain, identities, two PDSes that enforce scopes with their own matcher (written after the reference PDS, apart from the code under test), a group host and a browser. The real `@atmo-dev/groups` client and the real loopback page run against it, and `test/oauth.test.ts` runs the real atcute OAuth client against a mock transport: the consent callback (including cancellation during and right after the keychain write), token rotation, a 401 retry in the middle of a call, and group member binding. `test/picker.test.ts` runs the picker's own script against a stand-in DOM and a mock search provider.

See [standalone builds and releases](release.md) for platform requirements and the Homebrew update procedure.

## What has been verified

- **Offline:** everything the tests above cover.
- **Live, once, with an isolated test account:** browser sign-in through the picker by typing a handle, a grant of `atproto` only, then one consent for create on `xyz.statusphere.status`, three records created with the SDK and read back both through the session and as public reads with matching CIDs. Lexicon lookup and validation ran against the published Statusphere lexicon.
- **Mock only:** handle suggestions in the picker (mock provider, the page script run against a stand-in DOM, not a browser engine).
- **Not verified live:** anything with a group host or Spaces, acting as a group, updates, blobs, the MCP server with a real client, whether real servers accept each of the other scope strings, other PDS implementations, Linux and Windows. Credential reads of other writers' records and blobs rely on `@atmo-dev/groups`, which verifies them itself; there is no fixture for them here.

## Known limits

- A call cancelled during a group host check leaves that host marked unavailable in the same process for a minute (an MCP server answers "Request unavailable" until it clears).
- When two permissions for one space cannot be folded into one scope without granting more, each call asks for its own, so alternating such calls as a group can prompt repeatedly.
- The method guard for generic XRPC goes by method names, and DNS rebinding is narrowed, not closed. See [Safeguards and limits](safety.md).
