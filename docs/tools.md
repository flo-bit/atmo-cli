# Tools

The repository and XRPC tools follow Part 1 of Nick Gerakines' [proposal](https://discourse.atmosphere.community/t/1629). Part 2 (Spaces and Groups) was announced but not published when this was written, so those tools follow the real APIs instead: the `com.atproto.space.*` lexicons and group host 0.14.0.

`atmo tools` lists all of them, `atmo tools TOOL` prints one schema, `atmo call TOOL [JSON]` runs one. Blob downloads take `--out FILE`. A flag a command does not take is an error.

```sh
atmo call list_records '{"collection":"app.bsky.feed.post","limit":5}'
atmo call get_record '{"collection":"app.bsky.actor.profile","rkey":"self","repo":"bob.example"}'
atmo call group_get '{"group":"riders.groups.example"}'
atmo call space_list_records '{"space":"at:space/did:plc:…/app.example.forum/self"}'
# These write real data once approved:
atmo call create_record '{"collection":"app.example.note","record":{"text":"hello"}}'
atmo call space_create_record '{"space":"at:space/…","collection":"app.example.post","record":{"text":"hi"}}'
atmo call space_create_record '{"space":"at:space/…","collection":"app.example.post","record":{"text":"hi"},"asGroup":"riders.groups.example"}'
```

Anywhere the CLI takes JSON, pass inline JSON, `@FILE` or `-` for stdin (UTF-8, up to 8 MiB per argument). Use stdin only once. `atmo upload FILE` runs `upload_blob` directly (5 MiB max); MIME type comes from the extension or defaults to `application/octet-stream`. Override it with `--mime TYPE`, especially for stdin.

```sh
atmo call apply_writes @batch.json
printf '{}' | atmo call tid -
atmo upload photo.jpg
atmo upload - --mime image/png < image.png
```

The original shortcuts still work: `atmo create COLLECTION JSON`, `atmo query NSID [JSON] [--proxy DID#service]`, `atmo procedure NSID [JSON] [--proxy DID#service]`.

| Area | Tools |
| --- | --- |
| Public repository (Part 1) | `get_record`, `list_records`, `create_record`, `put_record`, `apply_writes`, `upload_blob` |
| Other services (Part 1) | `xrpc_query`, `xrpc_procedure` |
| Spaces | `space_list`, `space_get`, `space_members`, `space_writers`, `space_list_records`, `space_get_record`, `space_get_blob`, `space_create_record`, `space_put_record`, `space_apply_writes`, `space_create`, `space_put_members` |
| Groups, as a person | `group_resolve`, `group_host`, `group_list`, `group_get`, `group_members`, `group_list_records`, `group_get_blob`, `group_invites`, `group_join_requests`, `group_sent_invites`, `group_join`, `group_cancel_join`, `group_decline_invite`, `group_deny_join`, `group_can_create`, `group_redeem_code`, `group_create` |
| Groups, as the group | `group_admit`, `group_invite`, `group_update_about`, `group_set_join_policy` |
| Helpers, no account | `resolve_identity`, `get_blob`, `get_lexicon`, `validate`, `tid`, `cid`, `facets` |
| Destructive, off by default | `space_remove_members`, `space_update`, `group_leave`, `group_set_roles`, `group_remove_member`, `group_revoke_invite` |

## Repository and XRPC

- `put_record` only updates. It sends one `applyWrites#update`, not an upsert. Batches take creates and updates. Blobs are base64, up to 5 MiB, and the upload is checked against its CID.
- With `repo`, reads fetch another account's public records straight from its verified server, without credentials.
- XRPC needs a `service` (`did:…#fragment`) and asks for that one method there. Without one, `resolveHandle`, `resolveDid` and `resolveIdentity` are answered locally. From the CLI and SDK, other calls without a service go to your own server with existing grants.
- JSON answers are limited to 1 MiB. Generic XRPC answers have credential fields replaced with `[redacted]` and are wrapped as `{ "redacted": true, "result": … }`. Repository data is returned intact.

## Spaces

Spaces hold private and shared records. They are access-controlled, not end-to-end encrypted.

- Every space tool takes the full space URI (`at:space/{authority}/{type}/{key}`) and asks for a `space:` permission naming that type, authority and key, the collection for writes, and the action. A `repo:` grant never authorizes a space write.
- Writes go to the acting account's own repository in the space, on its own server. If that fails, the call fails. Nothing is ever written publicly instead.
- Reading your own records needs `read_self`. Reading another writer (`repo`) needs `read` for that space: `atmo` gets a delegation from your server, buys a space credential from the authority, and checks each record's CID (and MAC for a single record). Those listings have no cursor: raise `limit` (max 1000) and check `cutOff`.
- `space_get` and `space_members` answer for the space's authority. For someone else's space, `space_get` returns the published policy record if there is one.
- `space_list` without `spaceType` asks to list spaces of every type. Filter to keep the grant narrow.
- `space_create` takes an explicit policy object with `$type`. `space_put_members` adds members or raises their access; lowering an existing member's access needs destructive tools.
- Membership, role, policy and other control records (`org.atgrp.*`, `com.atproto.space.*`, `com.atproto.memberspace.*`) cannot be written with the record tools. Only the `group_*` and member tools write them.

## Atmosphere Groups

- A group is found by handle or DID. A handle must verify both ways, and its host is accepted only when the server's own DID document names a group host service at that address. An ordinary account is never treated as a group, and nothing is asked of any other server.
- As a person, host methods are called directly with service auth from your server, minted per call for that one method at that one host and never stored.
- `group_get` shows your membership, roles and allowed actions, and for members the roles and spaces with their policies. `group_members` and `group_list_records` paginate with `cursor`. `group_list` needs a `host`, or lists the groups your own server says you confirmed in.
- **Acting as the group is always explicit**, and always spelled `asGroup`: on a repository or space tool it is optional, on the group management tools (`group_admit`, `group_invite`, …) it is required. `group` only ever names the group you look at or take part in as yourself. `asGroup` never chooses where a record goes: the `space` does.
- A session as a group is a separate session on the group's account, approved at the group's host by a member who is signed in here, and stored per member. Every token the host issues for it (at approval, on refresh, and on a rotation in the middle of a call) is checked before it is stored: it must come from the group's own checked host and name that member. A token that fails is never stored or used, and a stored session without that verified binding is removed.
- A group is never signed in as a person: `atmo login GROUP` is refused, and a token response that names a member is refused for a personal session.
- Group hosts grant some things differently. An upload (`upload_blob` with `asGroup`) is granted only together with a write permission, so approve the record write first or both at once with `atmo.authorize([...])`. `space_list` with `asGroup` and no `spaceType` asks for read access to the group's spaces, because that is what a host answers with; pass a `spaceType` to keep it narrow. The host narrows it to the member's roles and checks them at every call. If it withholds something, the call fails with the host's refusal; after a role change, `atmo logout --group GROUP` makes the next call ask again.
- `group_create` and `group_redeem_code` are never retried, and a cancelled call is stopped before the request is sent. After an uncertain result, check before trying again.

## Helpers

`resolve_identity` verifies handles both ways. `get_blob` and the space blob tools check bytes against the CID. `get_lexicon` and `validate` resolve published lexicons through the namespace's DNS authority and its signed record, following references; `validate` checks a record, or XRPC params, input or output. `tid` creates or decodes record keys, `cid` computes record and blob CIDs, `facets` builds Bluesky rich text with byte offsets and resolved mentions.
