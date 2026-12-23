# Accounts and permissions

## How it works

`atmo` uses the [localhost OAuth exception](https://atproto.com/specs/oauth#localhost-client-development): the authorization server reads the requested scopes and callback URL from the client ID. Support for this is optional for servers.

Every tool works out the exact permission it needs from its own arguments: one collection and action, one MIME type, one method at one service, one space. A missing permission opens browser consent once, for what you already granted plus what the call needs. You can also ask for several up front at login. Granted permissions are compared by meaning, so a broader grant covers a narrower need without asking again.

## Accounts

```sh
atmo login                       # browser picker: remembered accounts, or type a handle or DID (optional online suggestions)
atmo login alice.example         # or a DID
atmo login alice.example --scope 'repo:app.example.note?action=create' \
  --for space_create_record '{"space":"at:space/did:plc:…/app.example.notes/self","collection":"app.example.note","record":{}}'
atmo accounts                    # remembered accounts, which is the default, which are signed in
atmo use bob.example             # change the default
atmo --as alice.example permissions
atmo logout [--forget] [--group riders.groups.example]
```

- The rename preserves the original keychain service, account index and lock file. macOS may ask to allow access to each item when switching from Bun to the standalone binary or after an upgrade. Verify the executable before approving.
- If the browser launcher is missing, the CLI shows a one-time URL only on a terminal. Keep it private. For MCP or redirected stderr, approve the required scopes first with `atmo login --for TOOL JSON` in a terminal.
- Each account has its own keychain item (`atp-cli` / `session:<did>`). A session as a group, approved by one member, has its own too. A non-secret index (`accounts`) remembers handles, names, picture references and the default.
- `--as HANDLE|DID` (or `ATMO_AS`, falling back to legacy `ATP_AS`) chooses the account for one command. Without it, the default from `atmo use` applies. A handle is resolved and verified once per command, never matched against a remembered name. Scripts and the MCP server pin a verified DID instead, see [MCP and SDK](mcp-sdk.md).
- `--scope` and `--for TOOL JSON` request several narrow permissions in one consent, so the first operations run without a second approval. `atmo scopes TOOL JSON` prints what a call needs.
- A session from the earlier single-account version is moved to its DID-keyed item on first use and keeps working. If that account is already known here, the old session is revoked and removed instead, so it cannot come back after a logout.
- `logout` revokes the account's session and every group session it approved. A session is listed in the index before its token is written, so one left by a cancelled or failed approval is still found and revoked. Remote revocation is best effort; check your account settings if needed.
