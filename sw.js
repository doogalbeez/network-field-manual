// Root scope preserves installed shortcuts after moving the manual.
const VERSION="nfm-2026-12-18-400";
const files=["./","index.html","Manual/index.html","manifest.webmanifest","apple-touch-icon.png","icon-192.png","icon-512.png","downloads/NetKit.zip"];
const paths=new Set(files.map(file=>new URL(file,self.registration.scope).href));
self.addEventListener("install",event=>event.waitUntil(
  caches.open(VERSION).then(cache=>cache.addAll(files)).then(()=>self.skipWaiting())
));
self.addEventListener("activate",event=>event.waitUntil(
  caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith("nfm-")&&k!==VERSION).map(k=>caches.delete(k)))).then(()=>self.clients.claim())
));
self.addEventListener("fetch",event=>{
  if(event.request.method!=="GET"||!paths.has(event.request.url))return;
  event.respondWith(caches.open(VERSION).then(async cache=>(await cache.match(event.request))||fetch(event.request)));
});
