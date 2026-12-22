// The loopback browser step: an optional account picker, then the OAuth callback. Bound to 127.0.0.1 for one sign-in.
// The picker filters remembered accounts in the page and takes a handle or DID. Nothing typed leaves the machine
// until an account is chosen, and then only to resolve that one name, unless the person turns on online
// suggestions, which names the provider that will see what is typed.
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { isDid, isHandle } from '@atcute/lexicons/syntax'
import { Failure, type Account, type Ctx } from './core'

export interface Pending<T> { url: URL; stateId: string; finish(params: URLSearchParams): Promise<T> }
export interface Flow<T> {
  /** Remembered accounts to offer. Undefined: no picker, `actor` is used directly. */
  accounts?: Account[]
  actor?: string
  /** Starts sign-in for the chosen account, or returns `done` when nothing needs approving. */
  begin(actor: string, redirectUri: string, signal: AbortSignal): Promise<Pending<T> | { done: T }>
  /** A remembered account's picture, verified, for the picker. */
  picture?(account: Account, signal: AbortSignal): Promise<{ type: string; data: Uint8Array }>
  /** Online handle suggestions from `provider`, used only while `on`. */
  search?: { provider: string; on: boolean; find(q: string, signal: AbortSignal): Promise<unknown[]>; enable(on: boolean): Promise<void> }
}

const page = (nonce: string, body: string, script = '') => new Response(`<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Atmo CLI</title>
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#fafafa;--fg:#18181b;--muted:#71717a;--line:#e4e4e7;--hover:#f4f4f5;--accent:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#18181b;--fg:#fafafa;--muted:#a1a1aa;--line:#3f3f46;--hover:#27272a;--accent:#60a5fa}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:15px/1.4 system-ui,sans-serif}
main{width:min(100%,24rem);padding:1.5rem}h1{font-size:1.1rem;font-weight:600;margin:0 0 1rem}
ul{list-style:none;margin:.75rem 0 0;padding:0}li button{display:flex;gap:.75rem;align-items:center;width:100%;padding:.5rem;border:0;border-radius:.5rem;background:none;color:inherit;font:inherit;text-align:left;cursor:pointer}
li button:hover,li button:focus-visible{background:var(--hover);outline:none}img,.ph{width:2rem;height:2rem;border-radius:50%;background:var(--line);flex:none}
small{display:block;color:var(--muted)}input{width:100%;padding:.6rem .75rem;border:1px solid var(--line);border-radius:.5rem;background:none;color:inherit;font:inherit}
input:focus{outline:2px solid var(--accent);outline-offset:-1px}p{color:var(--muted);margin:.75rem 0 0}
label{display:flex;gap:.5rem;align-items:baseline;margin:.75rem 0 0;color:var(--muted);font-size:.85rem}label input{width:auto;accent-color:var(--accent)}
</style><main>${body}</main>${script && `<script nonce="${nonce}">${script}</script>`}`, {
  headers: {
    'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; img-src 'self'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
  },
})

// Runs in the page. Text is only ever set through textContent. Remembered accounts are filtered locally and at once.
// Online suggestions are fetched only while the box is ticked: debounced, at least two characters, and an answer is
// shown only if it is for what is in the field now.
const picker = (key: string, accounts: Account[], search: boolean) => `
const key=${JSON.stringify(key)},known=${JSON.stringify(accounts.map(a => ({ did: a.did, handle: a.handle, displayName: a.displayName, avatar: !!a.avatar }))).replace(/</g, '\\u003c')};
const $=s=>document.querySelector(s),msg=$('#msg'),input=$('#q'),online=$('#online');let on=${search},found=[],seq=0,timer;
const post=(path,body)=>fetch(path,{method:'POST',headers:{'content-type':'application/json','x-atmo-key':key},body:JSON.stringify(body)}).catch(()=>null);
function row(a){const li=document.createElement('li'),b=document.createElement('button'),t=document.createElement('span'),s=document.createElement('small');
let pic;if(a.avatar){pic=document.createElement('img');pic.src='/avatar/'+key+'/'+encodeURIComponent(a.did);pic.alt=''}else{pic=document.createElement('span');pic.className='ph'}
t.textContent=a.displayName||a.handle||a.did;s.textContent=a.handle?'@'+a.handle:a.did;t.append(s);b.append(pic,t);b.onclick=()=>pick(a.did);li.append(b);return li}
const query=()=>input.value.trim().replace(/^@/,'').toLowerCase();
function show(){const q=query(),local=known.filter(a=>!q||[a.handle,a.displayName,a.did].some(v=>v&&v.toLowerCase().includes(q)));
$('#known').replaceChildren(...local.concat(found.filter(a=>!local.some(k=>k.did===a.did))).map(row))}
function suggest(){clearTimeout(timer);const q=query(),id=++seq;if(found.length){found=[];show()}if(!on||q.length<2||q.startsWith('did:'))return;
timer=setTimeout(async()=>{const r=await post('/search',{q});const d=r&&r.ok?await r.json().catch(()=>[]):[];if(id===seq&&on&&query()===q){found=Array.isArray(d)?d:[];show()}},250)}
let busy=false;async function pick(actor){if(busy)return;busy=true;msg.textContent='Opening sign-in…';
const r=await post('/pick',{actor});
const d=r&&await r.json().catch(()=>null);busy=false;if(d&&d.url)location.href=d.url;else msg.textContent=d&&d.done?'Done. Return to the terminal.':(d&&d.error)||'Could not start sign-in.'}
input.oninput=()=>{show();suggest()};input.onkeydown=e=>{if(e.key==='Enter'&&input.value.trim())pick(input.value.trim().replace(/^@/,''))};
if(online){online.checked=on;online.onchange=async()=>{on=online.checked;await post('/search/enable',{on});suggest()}}
show();input.focus();`

const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b))

/** Serves the picker and the callback, opens the browser, and resolves with what `finish` returns. */
export async function browser<T>(ctx: Pick<Ctx, 'open'>, signal: AbortSignal, flow: Flow<T>): Promise<T> {
  signal.throwIfAborted()
  const done = Promise.withResolvers<T>()
  done.promise.catch(() => {})
  const key = randomBytes(24).toString('base64url')
  const nonce = () => randomBytes(16).toString('base64')
  let pending: Pending<T> | undefined
  let searching = flow.search?.on === true
  let settled = false
  // One mutation at a time: a pick or a callback runs to completion before the next starts.
  let work: Promise<unknown> = Promise.resolve()
  const serial = <R>(fn: () => Promise<R>) => { const next = work.then(fn, fn); work = next.catch(() => {}); return next }
  const json = (data: unknown, status = 200) => Response.json(data, { status, headers: { 'cache-control': 'no-store' } })
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, development: false, async fetch(req) {
    const url = new URL(req.url)
    // The Host check stops DNS rebinding. The key stops other local pages from driving the picker.
    if (req.headers.get('host') !== `127.0.0.1:${server.port}`) return new Response(null, { status: 404 })
    if (url.pathname === '/callback' && req.method === 'GET') {
      return serial(async () => {
        const current = pending
        if (settled || !current || !same(url.searchParams.get('state') ?? '', current.stateId)) return new Response(null, { status: 404 })
        pending = undefined
        settled = true
        try {
          done.resolve(await current.finish(url.searchParams))
          return page(nonce(), '<h1>Signed in</h1><p>Return to the terminal. You can close this tab.</p>')
        } catch (e) {
          done.reject(e)
          return page(nonce(), '<h1>Sign-in failed</h1><p>Return to the terminal.</p>')
        }
      })
    }
    if (!flow.accounts) return new Response(null, { status: 404 })
    if (url.pathname === '/' && req.method === 'GET' && same(url.searchParams.get('k') ?? '', key)) {
      const n = nonce()
      const provider = flow.search?.provider.replace(/[^a-z0-9.-]/gi, '')
      const toggle = provider ? `<label><input type="checkbox" id="online"><span>Suggest handles as I type. Sends what I type to ${provider}.</span></label>` : ''
      return page(n, `<h1>Choose an Atmosphere account</h1><input id="q" placeholder="Handle or DID" aria-label="Handle or DID" autocomplete="off" autocapitalize="none" spellcheck="false">${toggle}<ul id="known"></ul><p id="msg" role="status"></p>`, picker(key, flow.accounts, searching))
    }
    const avatar = /^\/avatar\/([^/]+)\/([^/]+)$/.exec(url.pathname)
    if (avatar && req.method === 'GET' && same(avatar[1]!, key)) {
      const account = flow.accounts.find(a => a.did === decodeURIComponent(avatar[2]!) && a.avatar)
      const found = account && await flow.picture?.(account, AbortSignal.any([signal, AbortSignal.timeout(5000)])).catch(() => undefined)
      if (!found) return new Response(null, { status: 404 })
      return new Response(found.data, { headers: { 'content-type': found.type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } })
    }
    if (!same(req.headers.get('x-atmo-key') ?? '', key)) return new Response(null, { status: 404 })
    const posted = req.method === 'POST' && req.headers.get('content-type') === 'application/json'
    if (url.pathname === '/search/enable' && posted && flow.search) {
      const body = await req.json().catch(() => null) as { on?: unknown } | null
      if (typeof body?.on !== 'boolean') return json({}, 400)
      searching = body.on
      await serial(() => flow.search!.enable(searching)).catch(() => {})
      return json({ on: searching })
    }
    if (url.pathname === '/search' && posted && flow.search) {
      // Nothing typed is sent on unless suggestions were turned on in the page.
      const body = await req.json().catch(() => null) as { q?: unknown } | null
      if (!searching || settled || typeof body?.q !== 'string' || body.q.length < 2 || body.q.length > 253) return json([])
      const found = await flow.search.find(body.q, AbortSignal.any([signal, AbortSignal.timeout(5000)])).catch(() => [])
      // Only a DID, a handle and a name are passed to the page: no remote picture, no other field.
      return json((Array.isArray(found) ? found : []).flatMap(a => {
        const actor = a as { did?: unknown; handle?: unknown; displayName?: unknown }
        return isDid(actor?.did) && isHandle(actor.handle) && actor.handle !== 'handle.invalid'
          ? [{ did: actor.did, handle: actor.handle, displayName: typeof actor.displayName === 'string' ? actor.displayName.slice(0, 640) : undefined }] : []
      }).slice(0, 6))
    }
    if (url.pathname === '/pick' && posted) {
      const body = await req.json().catch(() => null) as { actor?: unknown } | null
      if (typeof body?.actor !== 'string' || body.actor.length > 2048) return json({ error: 'Enter a handle.' }, 400)
      const actor = body.actor
      return serial(async () => {
        if (settled || signal.aborted) return json({ error: 'Sign-in already finished.' }, 409)
        try {
          pending = undefined // an earlier, unfinished choice is dropped
          const begun = await flow.begin(actor, redirectUri, signal)
          if ('done' in begun) { settled = true; done.resolve(begun.done); return json({ done: true }) }
          pending = begun
          return json({ url: pending.url.href })
        } catch (e) {
          return json({ error: e instanceof Failure ? e.message : 'Account not found.' }, 400)
        }
      })
    }
    return new Response(null, { status: 404 })
  } })
  const redirectUri = `http://127.0.0.1:${server.port}/callback`
  const cancel = () => done.reject(signal.reason)
  signal.addEventListener('abort', cancel, { once: true })
  try {
    let first = `http://127.0.0.1:${server.port}/?k=${key}`
    if (!flow.accounts) {
      const begun = await flow.begin(flow.actor ?? '', redirectUri, signal)
      if ('done' in begun) return begun.done
      pending = begun
      first = pending.url.href
    }
    signal.throwIfAborted()
    console.error('Approve in your browser.')
    await ctx.open(first, signal)
    return await done.promise
  } finally {
    signal.removeEventListener('abort', cancel)
    // Nothing started in the page may outlive this call: no late save, no second rotation.
    settled = true
    await work
    // Let the final page reach the browser, then close everything.
    await Promise.race([server.stop(), Bun.sleep(1000)])
    await server.stop(true)
  }
}
