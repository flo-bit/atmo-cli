# Development and verification

```sh
bun run check   # typecheck
bun test        # offline tests
bun run build   # native executable in dist/atmo
bun run smoke   # check that executable and a separately compiled offline MCP fixture
bun run bundle  # optional Bun JS bundles of the CLI and SDK in dist/
```

Tests run against an in-memory world (`test/world.ts`): keychain, identities, two PDSes that enforce scopes with their own matcher (written after the reference PDS, apart from the code under test), a group host and a browser. The real `@atmo-dev/groups` client and the real loopback page run against it, and `test/oauth.test.ts` runs the real atcute OAuth client against a mock transport: the consent callback (including cancellation during and right after the keychain write), token rotation, a 401 retry in the middle of a call, and group member binding. `test/picker.test.ts` runs the picker's own script against a stand-in DOM and a mock search provider. It checks DID-only recovery, cached details during outages, reassigned and removed handles, picture changes, filtering during refresh and cancellation of outstanding reads when sign-in finishes. The handle failure cases use the real local actor resolver with mock DID documents and handle lookups.

See [standalone builds and releases](release.md) for platform requirements and the Homebrew update procedure.

## What has been verified

- **Offline:** everything the tests above cover.
- **Live, once, with an isolated test account:** browser sign-in through the picker by typing a handle, a grant of `atproto` only, then one consent for create on `xyz.statusphere.status`, three records created with the SDK and read back both through the session and as public reads with matching CIDs. Lexicon lookup and validation ran against the published Statusphere lexicon.
- **Mock provider only:** automatic handle suggestions in the picker. In a real browser at 1280×800, 320×480 and 568×270, adding and clearing six mock results left the heading, input, provider notice and first remembered button in place. The focused button kept focus as results arrived. At 320×480, a mock DID-only row refreshed in place with a name, handle and picture. Focus and the next row's position stayed fixed, and an undecodable picture fell back to an initial.
- **Not verified live:** anything with a group host or Spaces, acting as a group, updates, blobs, the MCP server with a real client, whether real servers accept each of the other scope strings, other PDS implementations, Linux and Windows. Credential reads of other writers' records and blobs rely on `@atmo-dev/groups`, which verifies them itself; there is no fixture for them here.

- **Linux loader only (2026-12-23):** in a disposable, offline Ubuntu 24.04 arm64 container, `ctypes.CDLL('libsecret-1.so.0')` succeeded with `libsecret-1-0` installed, failed after moving its libraries to `/home/linuxbrew/.linuxbrew/lib`, then succeeded with that directory explicitly on `LD_LIBRARY_PATH`. This simulates the prefix, not a Homebrew installation. No keyring or OAuth was used.

## Installed login check

Pending separate approval. Use disposable desktop VMs on macOS and Linux, each with a fresh OS user, isolated unlocked keychain or Secret Service, clean browser profile without sync and a dedicated test account. Changing `HOME` alone does not isolate a keychain. Never attach personal keychains or log OAuth URLs, tokens or credential contents.

Before changing the public tap, stage the verified release formula in a local tap inside each VM. From the directory containing the reviewed `atmo.rb`:

```sh
export HOMEBREW_NO_AUTO_UPDATE=1
brew tap-new local/atmo-test
formula="$(brew --repository local/atmo-test)/Formula/atmo.rb"
cp atmo.rb "$formula"
brew install local/atmo-test/atmo
brew test local/atmo-test/atmo
```

1. Check `command -v atmo`, `atmo --version` and on macOS `codesign --verify --strict "$(command -v atmo)"`.
2. Run `atmo login` and approve in the local browser. In a new process run `atmo call list_records '{"collection":"app.bsky.feed.post","limit":1}'` twice without `repo` so it uses the session. Expect no new consent. Repeat through a trusted local MCP client using the installed path and `--as TEST_DID mcp`.
3. Run `brew reinstall local/atmo-test/atmo`, then repeat the read. Test the missing opener in an unrecorded terminal with `binary=$(command -v atmo); PATH=/nonexistent "$binary" login`. Open the one-time picker URL manually in the VM. With stderr piped instead, expect a safe failure and no URL.
4. In a fresh snapshot, before installing, put the old formula in the same local tap: `git -C /path/to/homebrew-tap show 7dfd2a02d9d9b117a3217321fc1abf01b33d837b:Formula/atmo.rb > "$formula"`. Install 0.2.0, sign in, copy the candidate over it with `cp atmo.rb "$formula"`, run `brew upgrade local/atmo-test/atmo` and repeat the read. Separately test a session created by reviewed legacy `bun atp.ts` before installing the candidate. Record OS, architecture, versions, consent and keychain prompts separately, including failures. Do not relax keychain access controls.
5. Run `atmo logout --forget`, revoke any remaining test authorizations and discard the VMs.

## Known limits

- A call cancelled during a group host check leaves that host marked unavailable in the same process for a minute (an MCP server answers "Request unavailable" until it clears).
- When two permissions for one space cannot be folded into one scope without granting more, each call asks for its own, so alternating such calls as a group can prompt repeatedly.
- The method guard for generic XRPC goes by method names, and DNS rebinding is narrowed, not closed. See [Safeguards and limits](safety.md).
