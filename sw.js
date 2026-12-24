// Root scope preserves installed shortcuts after moving the manual.
const VERSION="nfm-2026-12-23-420";
const files=["./","index.html","Manual/index.html","manifest.webmanifest","apple-touch-icon.png","icon-192.png","icon-512.png","downloads/NetKit.zip","HomeCheck/homecheck.py","downloads/HomeCheck-Windows.zip"];
const paths=new Set(files.map(file=>new URL(file,self.registration.scope).href));
self.addEventListener("install",event=>event.waitUntil(
  // "reload" skips the browser's 10-minute copy, which would lock an old page into the new version.
  caches.open(VERSION).then(cache=>cache.addAll(files.map(file=>new Request(file,{cache:"reload"})))).then(()=>self.skipWaiting())
));
self.addEventListener("activate",event=>event.waitUntil(
  caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith("nfm-")&&k!==VERSION).map(k=>caches.delete(k)))).then(()=>self.clients.claim())
));
self.addEventListener("fetch",event=>{
  if(event.request.method!=="GET")return;
  // Tabs live in the #hash, which is part of the request address here. Drop it, or a reload fails offline.
  const url=new URL(event.request.url);
  url.hash=url.search="";
  if(url.pathname.endsWith("/Manual/"))url.pathname+="index.html";
  if(!paths.has(url.href))return;
  event.respondWith(caches.open(VERSION).then(async cache=>(await cache.match(url.href))||fetch(event.request)));
});
