// The loopback browser step: an optional account picker, then the OAuth callback. Bound to 127.0.0.1 for one sign-in.
// The picker filters remembered accounts locally and sends handle prefixes to the named search provider.
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { isDid, isHandle } from '@atcute/lexicons/syntax'
import { describe, type Account, type Ctx } from './core'

export interface Pending<T> { url: URL; stateId: string; finish(params: URLSearchParams): Promise<T> }
export interface Flow<T> {
  /** Remembered accounts to offer. Undefined: no picker, `actor` is used directly. */
  accounts?: Account[]
  actor?: string
  /** Starts sign-in for the chosen account, or returns `done` when nothing needs approving. */
  begin(actor: string, redirectUri: string, signal: AbortSignal): Promise<Pending<T> | { done: T }>
  refresh?(account: Account, signal: AbortSignal): Promise<Account>
  /** A remembered account's picture, verified, for the picker. */
  picture?(account: Account, signal: AbortSignal): Promise<{ type: string; data: Uint8Array }>
  search?: Ctx['search']
}

const page = (nonce: string, body: string, script = '') => new Response(`<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Atmo CLI</title>
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#fafafa;--fg:#18181b;--muted:#71717a;--line:#e4e4e7;--hover:#f4f4f5;--accent:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#18181b;--fg:#fafafa;--muted:#a1a1aa;--line:#3f3f46;--hover:#27272a;--accent:#60a5fa}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;grid-template-columns:100%;place-items:center;background:var(--bg);color:var(--fg);font:15px/1.4 system-ui,sans-serif}
main{width:min(100%,24rem);padding:1.5rem}h1{font-size:1.1rem;font-weight:600;margin:0 0 1rem}
ul{list-style:none;margin:.75rem 0 0;padding:0}li button{display:flex;gap:.75rem;align-items:center;width:100%;padding:.5rem;border:0;border-radius:.5rem;background:none;color:inherit;font:inherit;text-align:left;cursor:pointer}
li button:hover,li button:focus-visible{background:var(--hover);outline:none}li button{height:3.5rem}.ph{display:grid;place-items:center;position:relative;width:2rem;height:2rem;border-radius:50%;background:var(--line);flex:none}
img{position:absolute;inset:0;width:100%;height:100%;border-radius:50%;object-fit:cover}.label,.label small{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
small{display:block;color:var(--muted)}input{width:100%;padding:.6rem .75rem;border:1px solid var(--line);border-radius:.5rem;background:none;color:inherit;font:inherit}
input:focus{outline:2px solid var(--accent);outline-offset:-1px}p{color:var(--muted);margin:.75rem 0 0}
main:has(#q){align-self:start;display:flex;flex-direction:column;height:100dvh;padding-block:clamp(.75rem,25svh - 6rem,12rem) .75rem;overflow-wrap:anywhere}
#q{font-size:1rem;flex:none}#provider{margin-top:.5rem}#known{overflow-y:auto;min-height:3.5rem;scrollbar-gutter:stable}
#msg:empty{margin:0}
</style><main>${body}</main>${script && `<script nonce="${nonce}">${script}</script>`}`, {
  headers: {
    'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; img-src 'self'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
  },
})

// Use the same handle-prefix allowlist on both sides. Skip common pasted app passwords and JWTs
// even when their characters would otherwise look like a handle.
const handlePrefix = /^(?=.{2,253}$)(?=.*[a-z])(?!did\.?$|(?:[a-z0-9]{4}-){3}[a-z0-9]{4}\.?$|eyj[^.]+\.[^.]+\.|.*-\.$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9][a-z0-9-]{0,62}\.?$/

// Runs in the page. Text is only ever set through textContent. Append online results without replacing focused local buttons.
const summary = (a: Account) => ({ did: a.did, handle: a.handle ?? null, displayName: a.displayName ?? null, avatar: !!a.avatar })
const picker = (key: string, accounts: Account[], search: boolean, refresh: boolean) => `
const key=${JSON.stringify(key)},known=${JSON.stringify(accounts.map(summary)).replace(/</g, '\\u003c')};
const $=s=>document.querySelector(s),msg=$('#msg'),input=$('#q'),list=$('#known');let seq=0,timer;
const post=(path,body)=>fetch(path,{method:'POST',headers:{'content-type':'application/json','x-atmo-key':key},body:JSON.stringify(body)}).catch(()=>null);
const visible=new Map();
function row(a){
  const li=document.createElement('li'),b=document.createElement('button'),pic=document.createElement('span'),t=document.createElement('span');
  const initial=document.createElement('span');let image;
  pic.className='ph';pic.ariaHidden='true';pic.append(initial);t.className='label';b.append(pic,t);b.onclick=()=>pick(a.did);li.append(b);
  function update(account){
    const handle=account.handle,name=account.displayName?.trim(),id=handle?'@'+handle:a.did;
    const distinct=name&&name!==a.did&&(!handle||name.replace(/^@/,'').toLowerCase()!==handle.toLowerCase());
    t.textContent=distinct?name:id;b.title=distinct?name+' '+id:id;
    if(distinct){const s=document.createElement('small');s.textContent=id;t.append(s)}
    initial.textContent=Array.from(distinct?name:handle||a.did.split(':').pop())[0]?.toUpperCase()||'?';
    if(image&&!account.updated)return;
    image?.remove();initial.hidden=false;
    if(account.avatar){
      const img=image=document.createElement('img');img.alt='';img.hidden=true;
      img.onload=()=>{if(image===img){img.hidden=false;initial.hidden=true}};img.onerror=()=>img.remove();
      pic.append(img);img.src='/avatar/'+key+'/'+encodeURIComponent(a.did)+(account.updated?'?new':'');
    }
  }
  visible.set(a.did,update);update(a);return li;
}
const matches=(a,q)=>!q||[a.handle,a.displayName,a.did].some(v=>v&&v.toLowerCase().includes(q));
const query=()=>input.value.trim().replace(/^@/,'').toLowerCase();
function show(){
  clearTimeout(timer);
  const id=++seq,q=query(),local=known.filter(a=>matches(a,q));
  visible.clear();list.replaceChildren(...local.map(row));list.scrollTop=0;
  if(!${search}||!${handlePrefix}.test(q))return;
  timer=setTimeout(async()=>{
    const r=await post('/search',{q}),d=r&&r.ok?await r.json().catch(()=>[]):[];
    if(id===seq&&query()===q&&Array.isArray(d))list.append(...d.filter(a=>!visible.has(a.did)).map(row));
  },250);
}
let busy=false;async function pick(actor){if(busy)return;busy=true;clearTimeout(timer);++seq;msg.textContent='Opening sign-in…';
const r=await post('/pick',{actor});
const d=r&&await r.json().catch(()=>null);busy=false;if(d&&d.url)location.href=d.url;else msg.textContent=d&&d.done?'Done. Return to the terminal.':(d&&d.error)||'Could not start sign-in.'}
input.oninput=show;input.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing&&input.value.trim())pick(input.value.trim().replace(/^@/,''))};
show();input.focus();
async function refreshRows(queue){
  for(const a of queue){
    const r=await post('/profile',{did:a.did}),d=r&&r.ok&&await r.json().catch(()=>null);
    if(!d||d.did!==a.did)continue;
    Object.assign(a,d);
    const update=visible.get(a.did);
    if(update)update(a);else if(matches(a,query()))list.append(row(a));
  }
}
if(${refresh}){const queue=known.values();for(let i=0;i<3;i++)refreshRows(queue)}`

const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b))

/** Serves the picker and the callback, opens the browser, and resolves with what `finish` returns. */
export async function browser<T>(ctx: Pick<Ctx, 'open'>, signal: AbortSignal, flow: Flow<T>): Promise<T> {
  signal.throwIfAborted()
  const done = Promise.withResolvers<T>()
  done.promise.catch(() => {})
  const key = randomBytes(24).toString('base64url')
  const nonce = () => randomBytes(16).toString('base64')
  let pending: Pending<T> | undefined
  const provider = flow.search?.provider.replace(/[^a-z0-9.-]/gi, '')
  // Completing sign-in cancels outstanding picker reads, never the consent or session write.
  const background = new AbortController()
  const readSignal = () => AbortSignal.any([signal, background.signal, AbortSignal.timeout(5000)])
  // DNS may ignore cancellation. Release the HTTP handler even if the lookup never returns.
  const readAccount = async <R>(account: Account, read: (a: Account, s: AbortSignal) => Promise<R>) => {
    const s = readSignal()
    if (s.aborted) return
    const cancelled = Promise.withResolvers<undefined>()
    const abort = () => cancelled.resolve(undefined)
    s.addEventListener('abort', abort, { once: true })
    try { return await Promise.race([read(account, s), cancelled.promise]) }
    catch { return undefined }
    finally { s.removeEventListener('abort', abort) }
  }
  // One mutation at a time: a pick or a callback runs to completion before the next starts.
  let work: Promise<unknown> = Promise.resolve()
  const serial = <R>(fn: () => Promise<R>) => { const next = work.then(fn, fn); work = next.catch(() => {}); return next }
  const json = (data: unknown, status = 200) => Response.json(data, { status, headers: { 'cache-control': 'no-store' } })
  const profiles = new Map<string, Promise<Account | undefined>>()
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, development: false, async fetch(req) {
    const url = new URL(req.url)
    // The Host check stops DNS rebinding. The key stops other local pages from driving the picker.
    if (req.headers.get('host') !== `127.0.0.1:${server.port}`) return new Response(null, { status: 404 })
    if (url.pathname === '/callback' && req.method === 'GET') {
      return serial(async () => {
        const current = pending
        if (background.signal.aborted || !current || !same(url.searchParams.get('state') ?? '', current.stateId)) return new Response(null, { status: 404 })
        pending = undefined
        background.abort()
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
      const disclosure = provider ? `<small id="provider">Searches ${provider} as you type.</small>` : ''
      return page(n, `<h1>Choose an Atmosphere account</h1><input id="q" placeholder="Handle or DID" aria-label="Handle or DID"${provider ? ' aria-describedby="provider"' : ''} autocomplete="off" autocapitalize="none" spellcheck="false">${disclosure}<ul id="known"></ul><p id="msg" role="status"></p>`, picker(key, flow.accounts, !!provider, !!flow.refresh))
    }
    const avatar = /^\/avatar\/([^/]+)\/([^/]+)$/.exec(url.pathname)
    if (avatar && req.method === 'GET' && same(avatar[1]!, key)) {
      const did = decodeURIComponent(avatar[2]!)
      const account = url.searchParams.has('new') ? await profiles.get(did) : flow.accounts.find(a => a.did === did)
      const found = account?.avatar && flow.picture && await readAccount(account, flow.picture)
      if (!found) return new Response(null, { status: 404 })
      return new Response(found.data, { headers: { 'content-type': found.type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } })
    }
    if (!same(req.headers.get('x-atmo-key') ?? '', key)) return new Response(null, { status: 404 })
    const posted = req.method === 'POST' && req.headers.get('content-type') === 'application/json'
    if (url.pathname === '/profile' && posted && flow.refresh && !background.signal.aborted) {
      const body = await req.json().catch(() => null) as { did?: unknown } | null
      const account = flow.accounts.find(a => a.did === body?.did)
      if (!account) return json(null, 404)
      if (!profiles.has(account.did)) {
        profiles.set(account.did, readAccount(account, flow.refresh))
      }
      const fresh = await profiles.get(account.did)
      return json(fresh ? { ...summary(fresh), updated: fresh.avatar !== account.avatar } : null)
    }
    if (url.pathname === '/search' && posted && provider && flow.search) {
      const body = await req.json().catch(() => null) as { q?: unknown } | null
      if (background.signal.aborted || typeof body?.q !== 'string' || !handlePrefix.test(body.q)) return json([])
      const found = await flow.search.find(body.q, readSignal()).catch(() => [])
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
        if (background.signal.aborted || signal.aborted) return json({ error: 'Sign-in already finished.' }, 409)
        try {
          pending = undefined // an earlier, unfinished choice is dropped
          const begun = await flow.begin(actor, redirectUri, signal)
          if ('done' in begun) { background.abort(); done.resolve(begun.done); return json({ done: true }) }
          pending = begun
          return json({ url: pending.url.href })
        } catch (e) {
          return json({ error: describe(e) }, 400)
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
    // Stop picker reads and drain mutations: no late save, no second rotation.
    background.abort()
    await work
    // Let the final page reach the browser, then close everything.
    await Promise.race([server.stop(), Bun.sleep(1000)])
    await server.stop(true)
  }
}
