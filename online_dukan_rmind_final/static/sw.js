const SHELL_CACHE = 'online-dukaan-shell-v3';
const PAGE_CACHE = 'online-dukaan-pages-v3';
const APP_SHELL = ['/static/manifest.json', '/static/css/style.css', '/static/offline.html'];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(SHELL_CACHE).then(cache => cache.addAll(APP_SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith('online-dukaan-pwa-') || (key.startsWith('online-dukaan-shell-') && key !== SHELL_CACHE)).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener('message', event => {
  if (event.data && event.data.type === 'CLEAR_PRIVATE_PAGES') event.waitUntil(caches.delete(PAGE_CACHE));
});
self.addEventListener('fetch', event => {
  const request = event.request, url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;
  const path = url.pathname;
  const excluded = ['/api/', '/login', '/register', '/forgot-password', '/logout', '/sw.js', '/health', '/registration-slip'];
  if (excluded.some(prefix => path === prefix || path.startsWith(prefix))) return;
  const wantsHtml = request.mode === 'navigate' || (request.headers.get('accept') || '').includes('text/html');
  if (wantsHtml) {
    event.respondWith((async () => {
      try {
        const response = await fetch(request);
        if (response.ok && (response.headers.get('content-type') || '').includes('text/html')) {
          const cache = await caches.open(PAGE_CACHE); await cache.put(request, response.clone());
        }
        return response;
      } catch (error) {
        return (await caches.match(request, {cacheName: PAGE_CACHE})) || caches.match('/static/offline.html', {cacheName: SHELL_CACHE});
      }
    })());
    return;
  }
  if (path.startsWith('/static/')) {
    event.respondWith((async () => {
      const cached = await caches.match(request, {cacheName: SHELL_CACHE}) || await caches.match(request);
      if (cached) return cached;
      try {
        const response = await fetch(request);
        if (response.ok) { const cache = await caches.open(SHELL_CACHE); await cache.put(request, response.clone()); }
        return response;
      } catch (error) { return new Response('', {status:503, statusText:'Offline'}); }
    })());
  }
});