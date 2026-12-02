// ON Training Center — API v2 (Cloudflare Worker + D1)
// Secrets: ADMIN_PASS, VAPID_PUBLIC, VAPID_PRIVATE_JWK, VAPID_SUBJECT
const H={'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'*','Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS','Content-Type':'application/json'};
const J=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:H});
const hoje=()=>new Date(Date.now()-3*36e5).toISOString().slice(0,10);
const uid=()=>crypto.randomUUID().slice(0,12);
const dig=s=>String(s||'').replace(/\D/g,'');
const enc=new TextEncoder();
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function hashPin(pin,salt){const k=await crypto.subtle.importKey('raw',enc.encode(pin),'PBKDF2',false,['deriveBits']);return salt+':'+hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:60000},k,256))}
async function checkPin(pin,h){if(!h)return false;const [s]=h.split(':');return (await hashPin(String(pin),s))===h}
const novoHash=pin=>hashPin(String(pin),uid());
const token=()=>hex(crypto.getRandomValues(new Uint8Array(24)));
async function limite(db,chave){const r=await db.prepare('SELECT n,ate FROM tentativas WHERE chave=?').bind(chave).first();return r&&r.ate>Date.now()&&r.n>=5}
async function falha(db,chave){const r=await db.prepare('SELECT n,ate FROM tentativas WHERE chave=?').bind(chave).first();const n=(r&&r.ate>Date.now()?r.n:0)+1;await db.prepare('INSERT OR REPLACE INTO tentativas VALUES(?,?,?)').bind(chave,n,Date.now()+15*60000).run()}
async function sessao(db,req,tipo){const t=(req.headers.get('Authorization')||'').replace('Bearer ','');if(!t)return null;const s=await db.prepare('SELECT * FROM sessoes WHERE token=? AND tipo=? AND exp>?').bind(t,tipo,Date.now()).first();return s}
const CAMPOS_ALUNO=['nome','whats','plano','valor','venc','treino','obj','status','nasc','pausa_ate'];

// ---------- Web Push (VAPID + aes128gcm, sem biblioteca) ----------
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const ub64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));
async function vapidJWT(env,aud){const key=await crypto.subtle.importKey('jwk',JSON.parse(env.VAPID_PRIVATE_JWK),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const h=b64u(enc.encode(JSON.stringify({typ:'JWT',alg:'ES256'}))),p=b64u(enc.encode(JSON.stringify({aud,exp:Math.floor(Date.now()/1000)+12*3600,sub:env.VAPID_SUBJECT||'mailto:admin@example.com'})));
 const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,enc.encode(h+'.'+p));return h+'.'+p+'.'+b64u(sig)}
async function hkdf(salt,ikm,info,len){const k=await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info},k,len*8))}
async function cifrar(sub,payload){
 const ua=ub64(sub.p256dh),auth=ub64(sub.auth),salt=crypto.getRandomValues(new Uint8Array(16));
 const eph=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
 const epub=new Uint8Array(await crypto.subtle.exportKey('raw',eph.publicKey));
 const uak=await crypto.subtle.importKey('raw',ua,{name:'ECDH',namedCurve:'P-256'},false,[]);
 const ecdh=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:uak},eph.privateKey,256));
 const ikm=await hkdf(auth,ecdh,new Uint8Array([...enc.encode('WebPush: info\0'),...ua,...epub]),32);
 const cek=await hkdf(salt,ikm,enc.encode('Content-Encoding: aes128gcm\0'),16),nonce=await hkdf(salt,ikm,enc.encode('Content-Encoding: nonce\0'),12);
 const data=new Uint8Array([...enc.encode(payload),2]);
 const ck=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['encrypt']);
 const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},ck,data));
 const rs=new Uint8Array([0,0,16,0]);
 return new Uint8Array([...salt,...rs,epub.length,...epub,...ct])}
async function enviarPush(env,sub,obj){
 try{const u=new URL(sub.endpoint),jwt=await vapidJWT(env,u.origin),body=await cifrar(sub,JSON.stringify(obj));
  const r=await fetch(sub.endpoint,{method:'POST',headers:{Authorization:'vapid t='+jwt+', k='+env.VAPID_PUBLIC,'Content-Encoding':'aes128gcm','Content-Type':'application/octet-stream',TTL:'86400'},body});
  if(r.status===404||r.status===410)await env.DB.prepare('DELETE FROM push_subs WHERE endpoint=?').bind(sub.endpoint).run();return r.ok}catch(e){return false}}
async function pushPara(env,alunoId,obj){
 const q=alunoId?env.DB.prepare('SELECT * FROM push_subs WHERE aluno=?').bind(alunoId):env.DB.prepare('SELECT * FROM push_subs');
 const {results}=await q.all();let ok=0;for(const s of results)if(await enviarPush(env,s,obj))ok++;return ok}

// ---------- Cobrança automática (cron diário) ----------
async function cobrancaAuto(env){
 if(!env.VAPID_PRIVATE_JWK)return;const h=hoje(),d3=new Date(Date.now()-3*36e5+3*864e5).toISOString().slice(0,10);
 const {results}=await env.DB.prepare("SELECT id,nome,venc FROM alunos WHERE status='ativo' AND (pausa_ate IS NULL OR pausa_ate<?) AND venc IN (?,?,?)").bind(h,d3,h,new Date(Date.now()-3*36e5-864e5).toISOString().slice(0,10)).all();
 for(const a of results){const t=a.venc===h?'Sua mensalidade vence hoje':a.venc<h?'Mensalidade em atraso':'Sua mensalidade vence em 3 dias';
  await pushPara(env,a.id,{titulo:'ON Training Center',texto:t+'. Toque para ver o PIX.',url:'./aluno.html'})}}

export default{
async scheduled(ev,env,ctx){ctx.waitUntil(cobrancaAuto(env))},
async fetch(req,env){
 if(req.method==='OPTIONS')return new Response(null,{headers:H});
 const url=new URL(req.url),p=url.pathname,db=env.DB,ip=req.headers.get('CF-Connecting-IP')||'x';
 try{
  if(p==='/')return J({status:'online',versao:2});
  // ---- login admin
  if(p==='/admin/login'&&req.method==='POST'){
   if(await limite(db,'adm:'+ip))return J({erro:'Muitas tentativas. Aguarde 15 minutos.'},429);
   const b=await req.json();
   if(!env.ADMIN_PASS||b.senha!==env.ADMIN_PASS){await falha(db,'adm:'+ip);return J({erro:'Senha inválida'},401)}
   const t=token();await db.prepare('INSERT INTO sessoes VALUES(?,?,?,?)').bind(t,'admin',null,Date.now()+30*864e5).run();
   return J({token:t,vapid:env.VAPID_PUBLIC||''})}
  // ---- login aluno
  if(p==='/aluno/login'&&req.method==='POST'){
   const b=await req.json(),w=dig(b.whats);
   if(await limite(db,'al:'+w)||await limite(db,'ip:'+ip))return J({erro:'Muitas tentativas. Aguarde 15 minutos.'},429);
   const a=await db.prepare("SELECT * FROM alunos WHERE whats=? AND status!='inativo'").bind(w).first();
   if(!a||!(await checkPin(b.pin,a.pin_hash))){await falha(db,'al:'+w);await falha(db,'ip:'+ip);return J({erro:'WhatsApp ou PIN incorretos'},401)}
   const t=token();await db.prepare('INSERT INTO sessoes VALUES(?,?,?,?)').bind(t,'aluno',a.id,Date.now()+60*864e5).run();
   return J({token:t,vapid:env.VAPID_PUBLIC||''})}
  // ================= ADMIN =================
  if(p.startsWith('/admin/')){
   if(!(await sessao(db,req,'admin')))return J({erro:'Não autorizado'},401);
   if(p==='/admin/tudo'){
    const q=t=>db.prepare('SELECT * FROM '+t).all().then(r=>r.results);
    const alunos=(await q('alunos')).map(({pin_hash,...x})=>x);
    const cfg={};(await q('config')).forEach(r=>cfg[r.k]=r.v);
    return J({alunos,aulas:await q('aulas'),treinos:await q('treinos'),avisos:await q('avisos'),pagamentos:await q('pagamentos'),checkins:await q('checkins'),config:cfg})}
   if(p==='/admin/aluno'&&req.method==='POST'){
    const b=await req.json(),id=b.id||uid(),w=dig(b.whats);
    if(!b.nome||w.length<10)return J({erro:'Nome e WhatsApp (com DDD) são obrigatórios'},400);
    const dup=await db.prepare('SELECT id FROM alunos WHERE whats=? AND id!=?').bind(w,id).first();if(dup)return J({erro:'Já existe aluno com esse WhatsApp'},400);
    const ex=await db.prepare('SELECT id FROM alunos WHERE id=?').bind(id).first();
    const v={nome:b.nome,whats:w,plano:b.plano||'Mensal',valor:+b.valor||0,venc:b.venc||hoje(),treino:b.treino||'',obj:b.obj||'',status:b.status||'ativo',nasc:b.nasc||'',pausa_ate:b.pausa_ate||null};
    if(ex){await db.prepare('UPDATE alunos SET '+CAMPOS_ALUNO.map(c=>c+'=?').join(',')+' WHERE id=?').bind(...CAMPOS_ALUNO.map(c=>v[c]),id).run();
     if(b.pin)await db.prepare('UPDATE alunos SET pin_hash=? WHERE id=?').bind(await novoHash(b.pin),id).run()}
    else{const pin=b.pin||String(1000+Math.floor(Math.random()*9000));
     await db.prepare('INSERT INTO alunos(id,nome,whats,pin_hash,plano,valor,venc,treino,obj,status,nasc,pausa_ate,criado) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,v.nome,v.whats,await novoHash(pin),v.plano,v.valor,v.venc,v.treino,v.obj,v.status,v.nasc,v.pausa_ate,hoje()).run();
     return J({ok:1,id,pin})}
    return J({ok:1,id})}
   if(p==='/admin/pin'&&req.method==='POST'){const b=await req.json(),pin=String(1000+Math.floor(Math.random()*9000));
    await db.prepare('UPDATE alunos SET pin_hash=? WHERE id=?').bind(await novoHash(pin),b.id).run();return J({ok:1,pin})}
   if(p==='/admin/pagar'&&req.method==='POST'){
    const b=await req.json(),a=await db.prepare('SELECT * FROM alunos WHERE id=?').bind(b.id).first();if(!a)return J({erro:'Aluno não encontrado'},404);
    const base=new Date(Math.max(new Date(a.venc+'T12:00'),new Date(hoje()+'T12:00')));base.setMonth(base.getMonth()+1);
    const nv=base.toISOString().slice(0,10);
    await db.batch([db.prepare('INSERT INTO pagamentos VALUES(?,?,?,?)').bind(uid(),a.id,a.valor,hoje()),db.prepare('UPDATE alunos SET venc=? WHERE id=?').bind(nv,a.id)]);
    return J({ok:1,venc:nv})}
   const tabs={'/admin/aula':['aulas',['nome','dia','hora','prof','vagas']],'/admin/treino':['treinos',['nome','texto']]};
   if(tabs[p]&&req.method==='POST'){const [t,cs]=tabs[p],b=await req.json(),id=b.id||uid();
    const ex=await db.prepare('SELECT id FROM '+t+' WHERE id=?').bind(id).first();
    if(ex)await db.prepare('UPDATE '+t+' SET '+cs.map(c=>c+'=?').join(',')+' WHERE id=?').bind(...cs.map(c=>b[c]??''),id).run();
    else await db.prepare('INSERT INTO '+t+'(id,'+cs.join(',')+') VALUES(?'+',?'.repeat(cs.length)+')').bind(id,...cs.map(c=>b[c]??'')).run();
    return J({ok:1,id})}
   if(p==='/admin/aviso'&&req.method==='POST'){const b=await req.json();
    if(!b.titulo||!b.texto)return J({erro:'Título e mensagem obrigatórios'},400);
    await db.prepare('INSERT INTO avisos VALUES(?,?,?,?,?)').bind(uid(),b.titulo,b.texto,b.para||'',hoje()).run();
    const n=env.VAPID_PRIVATE_JWK?await pushPara(env,b.para||null,{titulo:b.titulo,texto:b.texto,url:'./aluno.html'}):0;
    return J({ok:1,push:n})}
   if(p==='/admin/del'&&req.method==='POST'){const b=await req.json();
    if(!['alunos','aulas','treinos','avisos','pagamentos'].includes(b.tabela))return J({erro:'Tabela inválida'},400);
    await db.prepare('DELETE FROM '+b.tabela+' WHERE id=?').bind(b.id).run();
    if(b.tabela==='alunos')await db.batch([db.prepare('DELETE FROM checkins WHERE aluno=?').bind(b.id),db.prepare('DELETE FROM push_subs WHERE aluno=?').bind(b.id),db.prepare('DELETE FROM cargas WHERE aluno=?').bind(b.id)]);
    return J({ok:1})}
   if(p==='/admin/config'&&req.method==='POST'){const b=await req.json();
    for(const k of ['nome','pix','whats'])if(k in b)await db.prepare('INSERT OR REPLACE INTO config VALUES(?,?)').bind(k,String(b[k]||'')).run();return J({ok:1})}
   if(p==='/admin/sumidos'){const lim=new Date(Date.now()-3*36e5-14*864e5).toISOString().slice(0,10);
    const {results}=await db.prepare("SELECT a.id,a.nome,a.whats,MAX(c.data) ultimo FROM alunos a LEFT JOIN checkins c ON c.aluno=a.id WHERE a.status='ativo' GROUP BY a.id HAVING ultimo IS NULL OR ultimo<?").bind(lim).all();return J(results)}
   if(p==='/admin/importar'&&req.method==='POST'){ // migra o backup do KV antigo
    const b=await req.json();let n=0;
    for(const a of b.alunos||[]){const ex=await db.prepare('SELECT id FROM alunos WHERE whats=?').bind(dig(a.whats)).first();if(ex)continue;
     await db.prepare('INSERT INTO alunos(id,nome,whats,pin_hash,plano,valor,venc,treino,obj,status,nasc,criado) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(a.id||uid(),a.nome,dig(a.whats),await novoHash(a.pin||String(1000+Math.floor(Math.random()*9000))),a.plano||'Mensal',+a.valor||0,a.venc||hoje(),a.treino||'',a.obj||'',a.status||'ativo',a.nasc||'',hoje()).run();n++}
    return J({ok:1,importados:n})}
   return J({erro:'Rota inexistente'},404)}
  // ================= ALUNO =================
  if(p.startsWith('/aluno/')){
   const s=await sessao(db,req,'aluno');if(!s)return J({erro:'Sessão expirada'},401);
   const a=await db.prepare('SELECT * FROM alunos WHERE id=?').bind(s.aluno).first();if(!a||a.status==='inativo')return J({erro:'Acesso desativado'},401);
   if(p==='/aluno/checkin'&&req.method==='POST'){
    if(a.venc<hoje()&&false){}
    await db.prepare('INSERT OR IGNORE INTO checkins VALUES(?,?)').bind(a.id,hoje()).run();return J({ok:1})}
   if(p==='/aluno/push'&&req.method==='POST'){const b=await req.json();if(!b.endpoint||!b.keys)return J({erro:'Inscrição inválida'},400);
    await db.prepare('INSERT OR REPLACE INTO push_subs VALUES(?,?,?,?)').bind(a.id,b.endpoint,b.keys.p256dh,b.keys.auth).run();return J({ok:1})}
   if(p==='/aluno/carga'&&req.method==='POST'){const b=await req.json();if(!b.exercicio||!(+b.peso>=0))return J({erro:'Informe exercício e peso'},400);
    await db.prepare('INSERT INTO cargas VALUES(?,?,?,?,?)').bind(uid(),a.id,String(b.exercicio).slice(0,60),+b.peso,hoje()).run();return J({ok:1})}
   if(p==='/aluno/me'){
    const {pin_hash,...ver}=a,q=(sql,...b)=>db.prepare(sql).bind(...b).all().then(r=>r.results);
    const cfg={};(await q('SELECT * FROM config')).forEach(r=>cfg[r.k]=r.v);
    const aulas=await q('SELECT * FROM aulas'),avisos=await q("SELECT * FROM avisos WHERE para='' OR para IS NULL OR para=? ORDER BY rowid DESC LIMIT 30",a.id);
    const treino=a.treino?await db.prepare('SELECT * FROM treinos WHERE id=?').bind(a.treino).first():null;
    const ck=(await q('SELECT data FROM checkins WHERE aluno=? ORDER BY data DESC LIMIT 120',a.id)).map(r=>r.data);
    const cargas=await q('SELECT exercicio,peso,data FROM cargas WHERE aluno=? ORDER BY data DESC LIMIT 200',a.id);
    return J({aluno:ver,treino,aulas,avisos,checkins:ck,cargas,config:cfg,vapid:env.VAPID_PUBLIC||''})}
   return J({erro:'Rota inexistente'},404)}
 }catch(e){return J({erro:'Erro no servidor: '+e.message},500)}
 return J({erro:'Rota inexistente'},404)}}
