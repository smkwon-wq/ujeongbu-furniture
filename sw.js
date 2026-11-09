// 현황판 문지기 서비스워커 — 요청마다 .enc 를 받아 비밀번호 열쇠로 풀어 준다.
const PLAIN = new Set(['', 'index.html', 'sw.js', 'lock.json']);
const TYPES = {html:'text/html; charset=utf-8', js:'text/javascript', css:'text/css', json:'application/json',
  webp:'image/webp', jpg:'image/jpeg', jpeg:'image/jpeg', png:'image/png', svg:'image/svg+xml', gif:'image/gif',
  glb:'model/gltf-binary', pdf:'application/pdf', txt:'text/plain; charset=utf-8', ico:'image/x-icon'};
let KEY = null;
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => { if (e.data && e.data.type === 'forget') { KEY = null; } });

function idb() {
  return new Promise((ok, no) => { const r = indexedDB.open('ujb-lock', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
}
async function getKey() {
  if (KEY) return KEY;
  const db = await idb();
  const raw = await new Promise(ok => { const q = db.transaction('k').objectStore('k').get('key'); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); });
  if (!raw) return null;
  KEY = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  return KEY;
}

self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url), scope = new URL(self.registration.scope);
  if (req.method !== 'GET' || url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname)) return;
  let rel = decodeURIComponent(url.pathname.slice(scope.pathname.length));
  if (PLAIN.has(rel)) return;
  e.respondWith((async () => {
    let encPath = url.pathname;
    if (rel === 'home.html') { rel = 'index.html'; encPath = scope.pathname + 'index.html'; }
    else if (rel === '' || rel.endsWith('/')) { rel += 'index.html'; encPath += 'index.html'; }
    const key = await getKey();
    if (!key) {
      if (req.mode === 'navigate') return Response.redirect(scope.href + '?next=' + encodeURIComponent(rel), 302);
      return new Response('locked', {status: 403});
    }
    const r = await fetch(url.origin + encPath + '.enc', {cache: 'default'});
    if (!r.ok) return new Response('not found', {status: 404});
    const buf = await r.arrayBuffer();
    let plain;
    try { plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: buf.slice(0, 12)}, key, buf.slice(12)); }
    catch (err) { KEY = null; if (req.mode === 'navigate') return Response.redirect(scope.href + '?bad=1', 302); return new Response('bad key', {status: 403}); }
    const ext = rel.split('.').pop().toLowerCase();
    return new Response(plain, {headers: {'Content-Type': TYPES[ext] || 'application/octet-stream'}});
  })());
});
