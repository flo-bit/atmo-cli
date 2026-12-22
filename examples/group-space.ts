#!/usr/bin/env bun
// Read a group and one of its spaces, then post there as yourself and as the group.
// Usage: bun examples/group-space.ts alice.example riders.groups.example app.example.post
// This writes real data, visible to the space's readers, once approved.
import { createAtmo, describe } from '../sdk'

const [as, group, collection] = Bun.argv.slice(2)
if (!as || !group || !collection) throw new Error('Usage: group-space.ts HANDLE GROUP COLLECTION')
const atmo = createAtmo({ as })

try {
  const view = await atmo.tool.group_get({ group })
  console.log(view.displayName, view.viewer, view.spaces?.map((s: { uri: string }) => s.uri))
  const space = view.spaces?.[0]?.uri
  if (!space) throw new Error('No readable space.')

  // Every member's records, from the host's index.
  for await (const record of atmo.paginate('group_list_records', { group, space, limit: 50 }, { max: 20 })) console.log(record.repo, record.value)

  // As yourself: stored in your own repository in that space, on your own server.
  await atmo.tool.space_create_record({ space, collection, record: { text: 'hello', createdAt: new Date().toISOString() } })

  // As the group: `asGroup` is explicit. Approved at the group host, limited to your roles there.
  await atmo.tool.space_create_record({ space, collection, record: { text: 'from the group', createdAt: new Date().toISOString() }, asGroup: group })
} catch (e) {
  console.error(describe(e))
  process.exitCode = 1
}
