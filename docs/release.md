# Standalone builds and releases

No release or tap is required for local development. From the checkout with Bun 1.3.14:

```sh
bun install --frozen-lockfile
bun run check && bun test
bun run build && bun run smoke
```

`dist/atmo` embeds Bun. Copy just that executable to a directory on your PATH. It does not load a working directory's `.env` or `bunfig.toml`. The SDK and skill remain in the checkout.

## Targets and limits

- macOS and Linux, each on arm64 and x64. These are native Bun builds, not universal binaries. Target modern x64 CPUs and glibc Linux, not Alpine/musl. Windows is not packaged.
- Login requires a browser on the same machine and an unlocked credential store. On Linux, provide libsecret and a running Secret Service on the session bus. Installing the library alone does not provide a keyring.
- No Developer ID signing or notarization. Gatekeeper may block downloaded executables. Build from reviewed source if needed. SHA-256 checksums detect damaged downloads, not a compromised release.
- Smoke tests run the actual executable's version, schema and local TID commands outside the checkout. A separate compiled entry point uses the same CLI with mock identity, vault, browser and network for MCP initialization, tool listing and a TID call. It is not shipped. This does not verify native login or keychain integration.

## Maintainer steps

1. After review and approval, set `package.json` to the intended `X.Y.Z`, run the checks above and push the reviewed commit. Tag that exact commit `vX.Y.Z` and push the tag. Do not reuse a published version.
2. [Release](../.github/workflows/release.yml) checks the tag against the package version, tests and smoke-checks on all four native runners, then publishes `atmo-{darwin,linux}-{arm64,x64}.tar.gz`, `SHA256SUMS` and `atmo.rb` with the built-in GitHub token. The repository needs Actions and release write access. No npm publishing or tap credentials are involved.
3. Download the assets into an empty directory, run `shasum -a 256 -c SHA256SUMS` (or `sha256sum -c SHA256SUMS`), and inspect `atmo.rb` against the checksums and [template](../packaging/atmo.rb.in). To regenerate it locally, run `node packaging/release.mjs /path/to/assets vX.Y.Z` from this checkout.
4. Once separately approved, create `flo-bit/homebrew-tap` if needed. Copy the reviewed `atmo.rb` to `Formula/atmo.rb` there and commit and push it manually for each release. Only then test `brew install flo-bit/tap/atmo`, `atmo --version` and `brew test flo-bit/tap/atmo` on supported machines. Update the README when installation is actually available.
