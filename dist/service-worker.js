const CACHE = 'cyber-training-academy-offline-v1';
const SCOPE = self.registration.scope;
const HOME = new URL('./', SCOPE).href;
const INDEX = new URL('index.html', SCOPE).href;
const ASSETS = ['academy.webmanifest', 'academy-icon-192.png', 'academy-icon-512.png']
  .map((path) => new URL(path, SCOPE).href);

async function saveShell(response) {
  if (!response.ok || !response.headers.get('content-type')?.includes('text/html')) return false;
  const html = await response.clone().text();
  if (!html.includes('<meta name="academy-shell" content="standalone">')) return false;
  await (await caches.open(CACHE)).put(HOME, response.clone());
  return true;
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const shell = await fetch(HOME, { cache: 'reload', credentials: 'same-origin' });
    if (!await saveShell(shell)) throw new Error('The signed-in academy build was unavailable.');
    await (await caches.open(CACHE)).addAll(ASSETS);
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names.filter((name) => name.startsWith('cyber-training-academy-offline-') && name !== CACHE)
      .map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  url.search = '';
  url.hash = '';
  if (request.mode === 'navigate' && (url.href === HOME || url.href === INDEX)) {
    event.respondWith((async () => {
      let response;
      try {
        response = await fetch(request);
      } catch {
        return (await (await caches.open(CACHE)).match(HOME)) ?? Response.error();
      }
      // Leave sign-in redirects and error pages on the network. Only retain the static academy build.
      await saveShell(response).catch(() => false);
      return response;
    })());
  } else if (ASSETS.includes(url.href)) {
    event.respondWith((async () => (await (await caches.open(CACHE)).match(url.href)) ?? fetch(request))());
  }
});
