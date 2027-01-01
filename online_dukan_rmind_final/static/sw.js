const CACHE_NAME = 'online-dukaan-pwa-v2';
const APP_SHELL = [
  '/static/manifest.json',
  '/static/image/logo-192.png',
  '/static/image/logo-512.png',
  '/static/css/style.css',
  '/static/offline.html'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(function (cache) { return cache.addAll(APP_SHELL); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.filter(function (key) {
        return key !== CACHE_NAME;
      }).map(function (key) { return caches.delete(key); }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (event) {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;

  // Keep private and transactional pages network-only.
  const privatePrefixes = ['/api/', '/dashboard', '/pos', '/inventory',
    '/customers', '/sales', '/reports', '/settings', '/profile',
    '/super-admin', '/login', '/register', '/logout'];
  if (privatePrefixes.some(function (prefix) { return url.pathname.startsWith(prefix); })) return;

  if (request.mode === 'navigate') {
    if (url.pathname === '/') {
      event.respondWith(
        fetch(request).then(function (response) {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then(function (cache) { cache.put('/', copy); });
          }
          return response;
        }).catch(function () {
          return caches.match('/').then(function (cached) {
            return cached || caches.match('/static/offline.html');
          });
        })
      );
    }
    return;
  }

  if (url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.match(request).then(function (cached) {
        if (cached) return cached;
        return fetch(request).then(function (response) {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then(function (cache) { cache.put(request, copy); });
          }
          return response;
        });
      })
    );
  }
});
