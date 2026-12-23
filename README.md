# Atmo CLI

Use the Atmosphere from your terminal, a local MCP client or TypeScript. All three share the same tools and OAuth sessions for public records, Spaces, Groups, service calls and helpers.

**Experimental.** Groups and Spaces have only been tested offline. [Verification and limits](docs/development.md#what-has-been-verified)

## Install

For macOS and Linux releases (arm64 or x64) in the [Homebrew tap](https://github.com/flo-bit/homebrew-tap):

```sh
brew install flo-bit/tap/atmo
```

Alternatively, unpack the matching [release archive](https://github.com/flo-bit/atmo-cli/releases) and put `atmo` on your PATH, or [build from source](docs/release.md). Sign-in needs a local browser and an unlocked OS keychain. On Linux install your distribution's libsecret (`libsecret-1-0` on Debian/Ubuntu, `libsecret` on Fedora) and run a Secret Service on the session bus. [Platform and installation checks](docs/development.md#installed-login-check).

```sh
atmo --version
atmo tools
atmo call resolve_identity '{"actor":"bsky.app"}'  # no login needed
atmo login
atmo call list_records '{"collection":"app.bsky.feed.post","limit":3}'
```

Browser approvals grant reusable permissions. Writes are real and public unless directed to a space. Deletes are disabled.

[Accounts and permissions](docs/accounts.md) · [Tools](docs/tools.md) · [MCP and SDK](docs/mcp-sdk.md) · [Examples](examples) · [Agent skill](skills/atmo/SKILL.md) · [Safeguards](docs/safety.md)

## Credits

Inspired by Nick Gerakines' [Don't Build Another atproto MCP](https://ngerakines.leaflet.pub/3n57hezrglk2z) and his [proposal for PDS-native MCP tools](https://discourse.atmosphere.community/t/1629). Built on [atcute](https://github.com/mary-ext/atcute) and [`@atmo-dev/groups`](https://github.com/flo-bit/atmo-groups).
