// Compiled separately for smoke tests. Never ship this entry point or add a mock switch to atmo.
import { main } from '../atmo'
import { alice, world } from './world'

const { ctx, items } = world()
items.set(`session:${alice}`, '{}')
const get = ctx.vault.get
ctx.vault.get = request => {
  if (request.service !== 'atp-cli') throw new Error('Legacy keychain service changed')
  return get(request)
}
await main(Bun.argv.slice(2), options => ({ ...ctx, ...options }))
