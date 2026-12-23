---
name: atmo
description: Read and write Atmosphere (AT Protocol) data as the user's own account with the local `atmo` CLI, MCP tools or SDK. Use for public records, private or shared Spaces, Atmosphere Groups (membership, group spaces, acting as a group), calls to other services, and helpers such as lexicon validation, handle and DID resolution, TIDs, CIDs, verified blob downloads and rich text facets.
---

# Atmo CLI

One set of tools, reachable three ways: MCP tools (`create_record`, …), `atmo call TOOL JSON`, and `createAtmo()` in TypeScript. `atmo tools` lists them with descriptions.

## Rules

1. **Identity is explicit.** Use the account the user named: `atmo --as HANDLE …`, or `createAtmo({ as })`. An MCP server is already pinned to one account; do not try to switch. Never run `atmo use`, `atmo login` or `atmo logout` unless the user asked.
2. **Acting as a group is a separate, explicit choice**, always spelled `asGroup`. Pass it only when the user wants the group itself to act. Without it you act as the person. `group` only names a group you look at or join as yourself, and `space` decides where a record goes; neither makes you act as the group.
3. **Approvals belong to the user.** A call that lacks a permission opens their browser. Tell them what will be asked and why before the call. Ask for everything a task needs in one go (below), not one prompt per record.
4. **Private stays private.** For data in a space use the `space_*` tools with the full space URI. If one fails, report it. Never retry with `create_record` or any public tool, never leave `space` empty to "make it work", and never copy private content into a public record, a log or a reply the user did not ask for.
5. **Deletes are disabled.** Do not look for a way around it. Tools that end a membership or take access away exist only when the user enabled `--destructive`; confirm each such call with them first.
6. **Do not retry uncertain writes.** After a timeout or cancellation, read back (`list_records`, `space_list_records`, `group_get`) before writing again. `group_create` and `group_redeem_code` are never retried.
7. Never print tokens, invite codes or keychain contents. `describe(error)` is safe to show.

## Before writing

```sh
atmo call get_lexicon '{"nsid":"app.example.note"}'
atmo call validate '{"nsid":"app.example.note","record":{"text":"hi"}}'
atmo scopes create_record '{"collection":"app.example.note","record":{}}'
```

- `$type` is set from the collection. Add `createdAt` yourself where the lexicon wants it.
- `put_record` and `space_put_record` only replace an existing record. Use the create tool for a new one.
- For Bluesky posts, build `text` and `facets` with the `facets` tool. Offsets are UTF-8 bytes; do not compute them by hand.
- Upload a blob first (`upload_blob`, base64, 5 MiB), then put the returned `blob` object in the record. A blob meant for a space must only be cited from a record in that space.

## Many records

One approval, then atomic batches of 200:

```ts
import { createAtmo } from '/absolute/path/to/atmo-cli/sdk'
const atmo = createAtmo({ as: 'alice.example' })
await atmo.authorize([['create_record', { collection, record: {} }]])
const { written } = await atmo.createMany({ collection }, records)   // add `space` for a space, `asGroup` to act as a group
```

A failed batch throws with `written` and `uncertain`: the uncertain batch may or may not exist, so read back before resuming. List with `atmo.paginate(tool, args, { max })` or pass `cursor` yourself until it is absent.

## Spaces

A space is `at:space/{authority DID}/{type NSID}/{key}`. Each writer keeps their own records in it on their own server.

- Find them: `space_list` (filter by `spaceType`), or a group's spaces from `group_get`.
- Your own records: `space_list_records`, `space_get_record`, `space_create_record`, `space_put_record`, `space_apply_writes`.
- Someone else's records in a space you may read: add `repo` (a DID). No cursor there: set `limit` up to 1000 and check `cutOff`.
- Who may do what: `space_get` (policy), `space_members` (memberspace, authority only), `space_writers`.
- New space: `space_create` with an explicit policy, for example `{"$type":"com.atproto.memberspace.policy"}`. Add people with `space_put_members`; lowering someone's access is destructive.

## Groups

- Look up: `group_resolve` (no account), `group_get` (your roles, allowed actions, spaces and their policies), `group_members`, `group_list` with a `host`.
- Read a group space across all members: `group_list_records` with `group` and `space`, optional `collection`, `field` and `equals`. Blobs: `group_get_blob`.
- Take part: `group_join`, `group_cancel_join`, `group_invites`, `group_decline_invite`.
- Post in a group space as yourself: `space_create_record` with the space URI.
- Post or manage as the group: the same tools with `asGroup`, or `group_admit`, `group_invite`, `group_update_about`, `group_set_join_policy` (these take `asGroup`, not `group`). Memberships, roles and policies cannot be written with the record tools. Check `viewer.actions` from `group_get` first: the host only grants what the user's roles allow, and refuses the rest. To upload a file as the group, approve the record write that will cite it first: a host grants uploads only beside a write. Give `space_list` a `spaceType` when acting as a group.

## Other services

`xrpc_query` and `xrpc_procedure` need the service as `did#service`, for example `did:web:api.bsky.app#bsky_appview`. Use `validate` with `params`, `input` or `output` to check a call against its lexicon. Repository, space, group, account and credential methods are blocked there, as is any method named like a delete or removal on any service; use the dedicated tools.

## Reading errors

- `Invalid arguments: field: reason`: fix the named field against the tool schema.
- `XRPC failed: HTTP 403 …` or `Request reauthorize`: a permission is missing or was withheld. For a group, the user's roles may not allow it.
- `Request refused: <reason>`: the server said no. Asking again changes nothing.
- `Another atmo operation is in progress`: another process holds the lock. Wait and try once.
- `Run atmo login …` or `Session expired or revoked`: ask the user to sign in again.
- `Sign-in failed: invalid_client` or `unauthorized_client`: the server refused the client. Check server compatibility rather than retrying the session.
- `Cannot open a browser`: ask the user to run `atmo login --for TOOL JSON` in a terminal. Never request or log the one-time URL.
