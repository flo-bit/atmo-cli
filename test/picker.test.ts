// The picker page: its HTTP surface, and its script run against a small stand-in for the DOM.
import { expect, test } from 'bun:test'
import { accounts, login } from '../auth'
import { alice, bob, world, type World } from './world'

const carol = 'did:plc:carol222222222222222222c'
/** Online suggestions from a mock provider. Never the network. */
function withSearch(w: World, delay: (q: string) => number = () => 0) {
  const asked: string[] = []
  w.ctx.search = {
    provider: 'search.example',
    async find(q, signal) {
      asked.push(q)
      if (q === 'offline') throw new Error('unavailable')
      await Bun.sleep(delay(q))
      signal.throwIfAborted()
      return [
        { did: bob, handle: 'bob.test', displayName: `Bob <i> ${q}`, avatar: 'https://cdn.example/b.jpg', extra: 'x' },
        { did: carol, handle: 'carol.test' }, { did: 'nope', handle: 'x.test' }, { did: carol, handle: 'handle.invalid' }, 'junk',
        ...Array.from({ length: 9 }, (_, i) => ({ did: `did:plc:filler22222222222222222${i}`, handle: `f${i}.test` })),
      ] as never
    },
  }
  return asked
}

/** Just enough DOM for the picker script: elements with text, children, values and handlers. */
function dom(html: string, origin: string) {
  const el = (tag: string): any => ({ tag, children: [] as any[], textContent: '', value: '', className: '', src: '',
    append(...c: any[]) { this.children.push(...c) }, replaceChildren(...c: any[]) { this.children = c }, focus() {} })
  const ids: Record<string, any> = { '#q': el('input'), '#known': el('ul'), '#msg': el('p') }
  const location = { href: '' }
  const document = { querySelector: (s: string) => ids[s] ?? null, createElement: el }
  const script = /<script nonce="[^"]+">([\s\S]*)<\/script>/.exec(html)![1]!
  new Function('document', 'location', 'fetch', 'setTimeout', 'clearTimeout', script)(document, location, (path: string, init: RequestInit) => fetch(new URL(path, origin), init), setTimeout, clearTimeout)
  // Each row as a person reads it: the name, then the handle.
  const rows = () => (ids['#known'].children as any[]).map(li => { const t = li.children[0].children[1]; return `${t.textContent}${t.children[0].textContent}` })
  const type = (text: string) => { ids['#q'].value = text; ids['#q'].oninput() }
  return { ids, location, rows, type, click: (i: number) => ids['#known'].children[i].children[0].onclick() }
}
const until = async (ok: () => boolean) => { for (let i = 0; i < 200 && !ok(); i++) await Bun.sleep(10); if (!ok()) throw new Error('timed out waiting') }
const approve = async (url: string) => { const u = new URL(url); await fetch(`${u.searchParams.get('redirect')}?state=${u.searchParams.get('state')}&code=ok`).catch(() => {}) }

test('fresh login: automatic debounced handle suggestions with provider disclosure', async () => {
  const w = world()
  const asked = withSearch(w, q => q === 'bo' ? 150 : 0)
  const seen: Record<string, unknown> = {}
  w.browse = async url => {
    const u = new URL(url)
    if (u.origin === 'https://auth.test') return approve(url)
    const key = u.searchParams.get('k')!
    const html = await (await fetch(u)).text()
    seen.disclosed = html.includes('Searches search.example as you type.') && !html.includes('checkbox')
    seen.remote = /https?:\/\//.test(html)
    const post = (path: string, body: unknown, k = key) => fetch(new URL(path, u), { method: 'POST', headers: { 'content-type': 'application/json', 'x-atmo-key': k }, body: JSON.stringify(body) })
    seen.rejected = [(await post('/search', { q: 'bob' }, 'wrong')).status, (await post('/search/enable', { on: true })).status, (await fetch(new URL('/search?q=bob', u), { headers: { 'x-atmo-key': key } })).status]
    for (const q of ['x', 'did', bob, 'a b', 'a@b.test', 'https://bob.test', 'a..b', 'bob..', 'bob-.', 'did.', '123456', 'abcd-efgh-ijkl-mnop', 'abcd-efgh-ijkl-mnop.', 'eyjabc.eyjabc.abc', 'a'.repeat(64), 'abc.'.repeat(64)+'x']) await post('/search', { q })

    const page = dom(html, u.origin)
    seen.empty = page.rows()
    for (const text of ['b', 'bo', '@Bob']) { page.type(text); await Bun.sleep(30) }
    await until(() => page.rows().length > 0)
    seen.debounced = [...asked]
    seen.rows = page.rows()
    page.type('bob.')
    await until(() => page.rows().length > 0)
    seen.trailingDot = [...asked]
    // A slow answer for older text never replaces what is on screen for the current text.
    asked.length = 0
    page.type('bo'); await Bun.sleep(300) // sent, answers after 150 ms more
    page.type('carol')
    seen.clearedAtOnce = page.rows()
    await until(() => asked.includes('carol') && page.rows().length > 0)
    await Bun.sleep(250)
    seen.fresh = page.rows().some(r => r.includes('carol')) && !page.rows().some(r => r.includes('Bob <i> bo@'))
    seen.staleShown = page.rows().some(r => r.startsWith('Bob <i> bo') && !r.startsWith('Bob <i> carol'))
    // One character, or a DID, is never sent.
    asked.length = 0
    page.type('c'); await Bun.sleep(350)
    page.type('did:plc:abc'); await Bun.sleep(350)
    seen.short = [...asked]
    // What reaches the page: DID, handle, name. No remote picture, no extra fields, at most six.
    seen.shape = await (await post('/search', { q: 'bob' })).json()
    // Choose a suggestion by DID, never by its unverified handle.
    page.type('bob')
    await until(() => page.rows().length > 0)
    page.click(0)
    await until(() => page.location.href !== '')
    await approve(page.location.href)
  }
  expect(await login(w.ctx)).toBe(bob)
  await w.state.browsing
  expect(seen).toEqual({
    disclosed: true, remote: false, rejected: [404, 404, 404],
    empty: [], debounced: ['bob'], trailingDot: ['bob', 'bob.'], rows: expect.arrayContaining(['Bob <i> bob@bob.test', 'carol.test@carol.test']),
    clearedAtOnce: [], fresh: true, staleShown: false, short: [],
    shape: [{ did: bob, handle: 'bob.test', displayName: 'Bob <i> bob' }, { did: carol, handle: 'carol.test' }, ...Array.from({ length: 4 }, (_, i) => ({ did: `did:plc:filler22222222222222222${i}`, handle: `f${i}.test` }))],
  })
  // The account that signed in is the verified one.
  expect((await accounts(w.ctx)).map(a => [a.did, a.handle, a.active])).toEqual([[bob, 'bob.test', true]])
  expect(JSON.parse(w.items.get('accounts')!)).not.toHaveProperty('search')
})

test('returning login: remembered accounts match at once and locally; suggestions add to them without duplicates', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  await login(w.ctx, 'bob.test')
  w.items.set('accounts', JSON.stringify({ ...JSON.parse(w.items.get('accounts')!), search: false }))
  const asked = withSearch(w)
  const seen: Record<string, unknown> = {}
  w.browse = async url => {
    const u = new URL(url)
    if (u.origin === 'https://auth.test') return approve(url)
    const page = dom(await (await fetch(u)).text(), u.origin)
    seen.all = page.rows()
    page.type('ali')
    seen.immediate = page.rows() // no wait, no request
    seen.asked = asked.length
    page.type('bob')
    seen.localFirst = page.rows()
    const localButton = page.ids['#known'].children[0].children[0]
    await until(() => page.rows().length > 1)
    seen.preserved = localButton === page.ids['#known'].children[0].children[0]
    seen.merged = page.rows().filter(r => r.includes('bob.test')).length // remembered Bob is not listed twice
    seen.added = page.rows().some(r => r.includes('carol.test'))
    page.type('ali')
    page.click(0)
    await until(() => page.ids['#msg'].textContent.startsWith('Done') || page.location.href !== '')
    if (page.location.href) await approve(page.location.href)
  }
  expect(await login(w.ctx)).toBe(alice)
  await w.state.browsing
  expect(JSON.parse(w.items.get('accounts')!)).not.toHaveProperty('search')
  expect(seen).toEqual({ preserved: true, all: ['alice.test@alice.test', 'bob.test@bob.test'], immediate: ['alice.test@alice.test'], asked: 0, localFirst: ['bob.test@bob.test'], merged: 1, added: true })
})

test('offline search leaves local matches and direct DID entry available', async () => {
  const w = world()
  await login(w.ctx, 'alice.test')
  const asked = withSearch(w)
  const seen: string[][] = []
  w.browse = async url => {
    const u = new URL(url)
    const page = dom(await (await fetch(u)).text(), u.origin)
    page.type('offline'); await Bun.sleep(400)
    seen.push(page.rows())
    page.type('ali'); seen.push(page.rows())
    page.type(bob); await Bun.sleep(350)
    page.ids['#q'].onkeydown({ key: 'Enter' })
    await until(() => page.location.href !== '')
    await approve(page.location.href)
  }
  expect(await login(w.ctx)).toBe(bob)
  await w.state.browsing
  expect(asked).toEqual(['offline'])
  expect(seen).toEqual([[], ['alice.test@alice.test']])
})

test('without a search provider the picker still works: local matches and direct handle entry', async () => {
  const w = await (async () => { const w = world(); await login(w.ctx, 'alice.test'); return w })()
  delete w.ctx.search
  const seen: Record<string, unknown> = {}
  w.browse = async url => {
    const u = new URL(url)
    if (u.origin === 'https://auth.test') return approve(url)
    const html = await (await fetch(u)).text()
    seen.disclosure = html.includes('id="provider"')
    seen.search = (await fetch(new URL('/search', u), { method: 'POST', headers: { 'content-type': 'application/json', 'x-atmo-key': u.searchParams.get('k')! }, body: '{"q":"bob"}' })).status
    const page = dom(html, u.origin)
    page.type('@bob.test')
    seen.noMatch = page.rows()
    page.ids['#q'].onkeydown({ key: 'Enter' })
    await until(() => page.location.href !== '')
    await approve(page.location.href)
  }
  expect(await login(w.ctx)).toBe(bob)
  await w.state.browsing
  expect(seen).toEqual({ disclosure: false, search: 404, noMatch: [] })
})
