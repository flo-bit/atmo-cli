// The picker page: its HTTP surface, and its script run against a small stand-in for the DOM.
import { expect, test } from 'bun:test'
import { FailedHandleResolutionError, LocalActorResolver } from '@atcute/identity-resolver'
import { accounts, login } from '../auth'
import { browser } from '../ui'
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
  const el = (tag: string): any => ({ tag, children: [] as any[], text: '', get textContent() { return this.text }, set textContent(v: string) { this.text = v; this.children = [] }, value: '', className: '', src: '',
    append(...c: any[]) { this.children.push(...c); for (const child of c) child.remove = () => this.children.splice(this.children.indexOf(child), 1) }, replaceChildren(...c: any[]) { this.children = c }, focus() {} })
  const ids: Record<string, any> = { '#q': el('input'), '#known': el('ul'), '#msg': el('p') }
  const location = { href: '' }
  const document = { querySelector: (s: string) => ids[s] ?? null, createElement: el }
  const script = /<script nonce="[^"]+">([\s\S]*)<\/script>/.exec(html)![1]!
  new Function('document', 'location', 'fetch', 'setTimeout', 'clearTimeout', script)(document, location, (path: string, init: RequestInit) => fetch(new URL(path, origin), init), setTimeout, clearTimeout)
  // Each row as a person reads it: the name, then the handle.
  const rows = () => (ids['#known'].children as any[]).map(li => { const t = li.children[0].children[1]; return `${t.textContent}${t.children[0]?.textContent ?? ''}` })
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
    empty: [], debounced: ['bob'], trailingDot: ['bob', 'bob.'], rows: expect.arrayContaining(['Bob <i> bob@bob.test', '@carol.test']),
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
  expect(seen).toEqual({ preserved: true, all: ['@alice.test', '@bob.test'], immediate: ['@alice.test'], asked: 0, localFirst: ['@bob.test'], merged: 1, added: true })
})

test('DID-only entries recover verified handles and local pictures without replacing buttons or writing the index', async () => {
  const w = world()
  const index = JSON.stringify({ accounts: [{ did: alice }, { did: bob, handle: 'old.test' }, { did: carol }], groups: {} })
  w.items.set('accounts', index)
  const cid = await w.blob(Uint8Array.of(137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3))
  w.records.set(`${alice}/app.bsky.actor.profile/self`, { displayName: 'Alice', avatar: { ref: { $link: cid } } })
  w.records.set(`${bob}/app.bsky.actor.profile/self`, { displayName: ' @Bob.Test ' })
  const seen: Record<string, unknown> = {}
  w.browse = async url => {
    const u = new URL(url)
    const page = dom(await (await fetch(u)).text(), u.origin)
    const button = () => page.ids['#known'].children[0].children[0]
    const first = button()
    seen.initial = page.rows()
    const post = (did: string, key = u.searchParams.get('k')!) => fetch(new URL('/profile', u), { method: 'POST', headers: { 'content-type': 'application/json', 'x-atmo-key': key }, body: JSON.stringify({ did }) })
    seen.rejected = [(await post(alice, 'wrong')).status, (await post('did:web:other.test')).status]
    await until(() => page.rows().includes('Alice@alice.test') && page.rows().includes('@bob.test'))
    seen.fresh = page.rows()
    seen.same = first === button() && w.items.get('accounts') === index
    const img = first.children[0].children[1]
    const picture = await fetch(new URL(img.src, u))
    seen.picture = [img.src.startsWith('/avatar/'), picture.status, picture.headers.get('content-type')]
    page.type('alice.test'); seen.filtered = page.rows()
    page.click(0); await until(() => !!page.location.href); await approve(page.location.href)
  }
  expect(await login(w.ctx, undefined, [], AbortSignal.timeout(4000))).toBe(alice)
  await w.state.browsing
  expect(seen).toEqual({ initial: [alice, '@old.test', carol], rejected: [404, 404], fresh: ['Alice@alice.test', '@bob.test', carol], same: true, picture: [true, 200, 'image/png'], filtered: ['Alice@alice.test'] })
})

// Inspect keyed loopback responses without choosing an account.
async function inspectPicker(w: World, inspect: (url: URL) => Promise<void>) {
  const stop = new Error('inspection complete')
  w.ctx.open = async url => { await inspect(new URL(url)); throw stop }
  await login(w.ctx).catch(e => { if (e !== stop) throw e })
}

test('temporary reverse lookup and profile failures keep cached details, not a reassigned or removed handle', async () => {
  for (const mode of ['offline', 'moved', 'removed']) {
    const w = world()
    const avatar = await w.blob(Uint8Array.of(137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3))
    w.items.set('accounts', JSON.stringify({ accounts: [{ did: alice, handle: 'alice.test', displayName: 'Cached', avatar }], groups: {} }))
    if (mode === 'removed') delete w.handles['alice.test']
    w.ctx.actors = new LocalActorResolver({
      didDocumentResolver: w.ctx.actors.didDocumentResolver,
      handleResolver: { async resolve(h) { if (mode === 'offline') throw new FailedHandleResolutionError(h); return bob } },
    })
    await inspectPicker(w, async u => {
      const key = u.searchParams.get('k')!
      const response = await fetch(new URL('/profile', u), { method: 'POST', headers: { 'x-atmo-key': key, 'content-type': 'application/json' }, body: JSON.stringify({ did: alice }) })
      expect(await response.json()).toEqual({ did: alice, handle: mode === 'offline' ? 'alice.test' : null, displayName: 'Cached', avatar: true, updated: false })
      expect((await fetch(new URL(`/avatar/${key}/${encodeURIComponent(alice)}`, u))).status).toBe(200)
    })
  }
})

test('refresh respects an active filter and replaces or removes cached pictures', async () => {
  const w = world()
  const bytes = Uint8Array.of(137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3)
  const cid = await w.blob(bytes)
  w.items.set('accounts', JSON.stringify({ accounts: [{ did: alice, avatar: 'old' }, { did: bob, handle: 'bob.test', avatar: 'old' }], groups: {} }))
  w.records.set(`${alice}/app.bsky.actor.profile/self`, { displayName: 'Bobbie', avatar: { ref: { $link: cid } } })
  w.records.set(`${bob}/app.bsky.actor.profile/self`, { displayName: 'Bob' })
  await inspectPicker(w, async u => {
    const page = dom(await (await fetch(u)).text(), u.origin)
    page.type('bob')
    expect(page.rows()).toEqual(['@bob.test'])
    const pictures = (i: number) => page.ids['#known'].children[i].children[0].children[0].children
    expect(pictures(0)).toHaveLength(2)
    await until(() => page.rows().length === 2 && page.rows()[0] === 'Bob@bob.test')
    expect(page.rows()).toEqual(['Bob@bob.test', 'Bobbie@alice.test'])
    expect(pictures(0)).toHaveLength(1)
    expect(new Uint8Array(await (await fetch(new URL(pictures(1)[1].src, u))).arrayBuffer())).toEqual(bytes)
  })
})

test('sign-in releases profile and avatar handlers even when both lookups ignore abort forever', async () => {
  const profile = Promise.withResolvers<AbortSignal>(), avatar = Promise.withResolvers<AbortSignal>()
  const never = new Promise<never>(() => {})
  const deadline = AbortSignal.timeout(2000)
  const open = async (url: string) => {
    const u = new URL(url)
    const post = (path: string, body: unknown) => fetch(new URL(path, u), { method: 'POST', headers: { 'x-atmo-key': u.searchParams.get('k')!, 'content-type': 'application/json' }, body: JSON.stringify(body) })
    const pending = post('/profile', { did: bob })
    const picture = fetch(new URL(`/avatar/${u.searchParams.get('k')}/${encodeURIComponent(bob)}`, u))
    const signals = await Promise.all([profile.promise, avatar.promise])
    expect(signals.every(s => !s.aborted)).toBe(true)
    expect(await (await post('/pick', { actor: alice })).json()).toEqual({ done: true })
    expect(signals.every(s => s.aborted)).toBe(true)
    expect(await (await pending).json()).toBeNull()
    expect((await picture).status).toBe(404)
  }
  expect(await browser({ open }, deadline, {
    accounts: [{ did: alice }, { did: bob, avatar: 'cached' }], begin: async actor => ({ done: actor }),
    refresh: (_, signal) => { profile.resolve(signal); return never },
    picture: (_, signal) => { avatar.resolve(signal); return never },
  })).toBe(alice)
  expect(deadline.aborted).toBe(false)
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
  expect(seen).toEqual([[], ['@alice.test']])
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
