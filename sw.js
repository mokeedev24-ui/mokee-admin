const V='mokee-v100';const FILES=['./','index.html','manifest.webmanifest','icon-192.png','icon-512.png','apple-touch-icon.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(FILES)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET'||new URL(r.url).origin!==location.origin)return;
e.respondWith(fetch(r).then(res=>{const cp=res.clone();caches.open(V).then(c=>c.put(r,cp));return res}).catch(()=>caches.match(r).then(m=>m||caches.match('index.html'))))});

self.addEventListener('push',e=>{e.waitUntil(self.registration.showNotification('Mokee-Admin : à traiter',{body:'Des éléments sont en attente (rappels du jour ou dossiers). Touchez pour les voir.',icon:'icon-192.png',badge:'icon-192.png',tag:'mokee-daily',renotify:true,vibrate:[200,100,200,100,200],data:{url:'./#rappels'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(cl=>{for(const c of cl){if('focus' in c){try{if(c.navigate)c.navigate('./#rappels')}catch(x){}return c.focus()}}return self.clients.openWindow('./#rappels')}))});
