const C='on-aluno-v34',S=['./','./index.html','./icon-192.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(C).then(c=>Promise.all(S.map(u=>c.add(u).catch(()=>{})))).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x.startsWith('on-aluno-')&&x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET'||new URL(r.url).origin!==location.origin)return;
e.respondWith(fetch(r).then(x=>{if(x.ok){const y=x.clone();caches.open(C).then(c=>c.put(r,y))}return x}).catch(()=>caches.match(r).then(x=>x||caches.open(C).then(c=>c.match('./index.html')))))});
self.addEventListener('push',e=>{let d={titulo:'ON Training Center',texto:'Você tem um aviso novo.'};try{d=e.data.json()}catch{}
e.waitUntil(self.registration.showNotification(d.titulo,{body:d.texto,icon:'icon-192.png',badge:'icon-192.png',data:{url:d.url||'./index.html'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.matchAll({type:'window'}).then(l=>{for(const c of l)if('focus' in c)return c.focus();return clients.openWindow(e.notification.data.url)}))});






