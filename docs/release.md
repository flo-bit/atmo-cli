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
- Login requires a browser on the same machine and an unlocked credential store. On Linux, install the distribution's libsecret (`libsecret-1-0` on Debian/Ubuntu or `libsecret` on Fedora) and run an unlocked Secret Service such as GNOME Keyring on the session bus. The system loader must find `libsecret-1.so.0`, `libglib-2.0.so.0` and `libgobject-2.0.so.0` by name. Homebrew's prefix alone is not sufficient on a stock system.
- `bun run build` ad hoc signs macOS executables as `dev.atmo.cli` and runs `codesign --verify --strict`. Release CI verifies again before archiving. This does not guarantee keychain access across builds. No Developer ID signing or notarization. Gatekeeper may block downloaded executables. Build from reviewed source if needed. SHA-256 checksums detect damaged downloads, not a compromised release.
- Smoke tests run the actual executable's version, schema and local TID commands outside the checkout. A separate compiled entry point uses the same CLI with mock identity, vault, browser and network for MCP initialization, tool listing and a TID call. It is not shipped. This does not verify native login or keychain integration.

## Maintainer steps

1. After review and approval, set `package.json` to the intended `X.Y.Z`, run the checks above and push the reviewed commit. Tag that exact commit `vX.Y.Z` and push the tag. Do not reuse a published version.
2. [Release](../.github/workflows/release.yml) checks the tag against the package version, tests and smoke-checks on all four native runners, then publishes `atmo-{darwin,linux}-{arm64,x64}.tar.gz`, `SHA256SUMS` and `atmo.rb` with the built-in GitHub token. The repository needs Actions and release write access. No npm publishing or tap credentials are involved.
3. Download the assets into an empty directory, run `shasum -a 256 -c SHA256SUMS` (or `sha256sum -c SHA256SUMS`), and inspect `atmo.rb` against the checksums and [template](../packaging/atmo.rb.in). To regenerate it locally, run `node packaging/release.mjs /path/to/assets vX.Y.Z` from this checkout.
4. With separate approval, run the [isolated installation check](development.md#installed-login-check) using a local tap and the reviewed release formula on supported machines. Record the results before changing the public tap. Stop if installation, login or session reuse fails.
5. Only after those checks pass and the tap update is approved, copy that same `atmo.rb` to `Formula/atmo.rb` in `flo-bit/homebrew-tap`, review the diff, commit and push manually.
