// Offline-shell Service Worker for Visual Key Protocol (img-pgp) Studio PWA.
const CACHE_NAME = 'vkp-studio-v1';
const SHELL_ASSETS = [
  './',
  './index.html',
  './embed.html',
  './themes.css',
  './styles.css',
  './theme-manifest.js',
  './logger.js',
  './wasm-bridge.js',
  './vkp-lib.mjs',
  './image-prep.js',
  './app.js',
  './vkp.wasm',
  './manifest.webmanifest',
  './favicon.svg',
  './favicon-32.png',
  './apple-touch-icon.png',
  './icon-192.png',
  './icon-512.png',
  './maskable-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith('vkp-studio-') && k !== CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  if (event.request.headers.has('range')) return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res && res.ok && res.type === 'basic') {
          const clone = res.clone();
          caches
            .open(CACHE_NAME)
            .then((cache) => cache.put(event.request, clone))
            .catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(event.request))
  );
});
