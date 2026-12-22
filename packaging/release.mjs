import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const [, , dir, tag] = process.argv
if (!dir || !/^v\d+\.\d+\.\d+$/.test(tag)) throw new Error('Usage: node packaging/release.mjs DIR vX.Y.Z')
let formula = readFileSync(new URL('./atmo.rb.in', import.meta.url), 'utf8').replace('@VERSION@', tag.slice(1))
let sums = ''
for (const target of ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64']) {
  const name = `atmo-${target}.tar.gz`
  const hash = createHash('sha256').update(readFileSync(join(dir, name))).digest('hex')
  sums += `${hash}  ${name}\n`
  formula = formula.replace(`@${target}@`, hash)
}
writeFileSync(join(dir, 'SHA256SUMS'), sums)
writeFileSync(join(dir, 'atmo.rb'), formula)
