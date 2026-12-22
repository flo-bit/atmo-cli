#!/usr/bin/env bun
// Create many records as one pinned account, with one approval up front.
// Usage: bun examples/bulk-create.ts alice.example app.example.note notes.json
// This writes real, public data once approved.
import { createAtmo, describe } from '../sdk'

const [as, collection, file] = Bun.argv.slice(2)
if (!as || !collection || !file) throw new Error('Usage: bulk-create.ts HANDLE COLLECTION FILE.json')
const records = await Bun.file(file).json() as Record<string, unknown>[]

const atmo = createAtmo({ as }) // pinned: `atmo use` elsewhere cannot change who this script acts as
try {
  // Optional: check every record against the published lexicon before writing anything.
  for (const record of records) {
    const checked = await atmo.tool.validate({ nsid: collection, record })
    if (!checked.valid) throw new Error(`Invalid record: ${JSON.stringify(checked.issues)}`)
  }
  await atmo.authorize([['create_record', { collection: collection, record: {} }]])
  const { written } = await atmo.createMany({ collection }, records) // atomic batches of 200
  console.log(`Created ${written} records.`)
  for await (const record of atmo.paginate('list_records', { collection: collection, limit: 100 }, { max: 5 })) console.log(record.uri)
} catch (e) {
  console.error(describe(e))
  process.exitCode = 1
}
