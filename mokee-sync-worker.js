/* Mokee-Admin : service en ligne (Cloudflare Worker + base D1)
   Liaison requise : une base D1 liée au Worker sous le nom de variable  DB
   Les tables sont créées automatiquement au premier appel. Aucun secret à ajouter. */
const CORS={'access-control-allow-origin':'*','access-control-allow-headers':'content-type,authorization','access-control-allow-methods':'GET,POST,OPTIONS','access-control-max-age':'86400'};
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json; charset=utf-8',...CORS}});
const ERR=(m,s=400)=>J({error:m},s);
const ROLES=['admin','cadre','responsable','prestataire'];
const ALLOW={admin:null,cadre:null,
 responsable:['ops','groups','pl','pr','prg','prc','gn','gs','ge','dj','team','plans','contacts','tasks','fourn','biens','bz'],
 prestataire:['ops','groups','pl','pr','prg','prc','team','biens']};
const COLS=['ops','groups','pl','bo','biens','contacts','tasks','fourn','plans','cais','dv','pay','edl','arc','pr','prg','prc','gn','gs','ge','team','bz','dj'];
let ready=false;
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const sha=async s=>hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));
const rnd=n=>{const a=new Uint8Array(n);crypto.getRandomValues(a);return hex(a)};
const uid=()=>rnd(8);
async function init(env){if(ready)return;
 await env.DB.batch([
 env.DB.prepare('CREATE TABLE IF NOT EXISTS companies(id TEXT PRIMARY KEY,name TEXT,rec TEXT,seq INTEGER DEFAULT 0,created INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,cid TEXT,email TEXT UNIQUE,name TEXT,role TEXT,salt TEXT,hash TEXT,active INTEGER DEFAULT 1,created INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS sessions(th TEXT PRIMARY KEY,uid TEXT,cid TEXT,exp INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS records(cid TEXT,col TEXT,id TEXT,data TEXT,u INTEGER,del INTEGER DEFAULT 0,PRIMARY KEY(cid,col,id))'),
 env.DB.prepare('CREATE INDEX IF NOT EXISTS rec_u ON records(cid,u)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS fails(k TEXT PRIMARY KEY,n INTEGER,until INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS push(endpoint TEXT PRIMARY KEY,cid TEXT,uid TEXT,tz TEXT,last TEXT,created INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS audit(id TEXT PRIMARY KEY,ts INTEGER,act TEXT,cid TEXT,cname TEXT,info TEXT)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS announces(id TEXT PRIMARY KEY,ts INTEGER,title TEXT,body TEXT,exp INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS shares(tok TEXT PRIMARY KEY,cid TEXT,did TEXT,data TEXT,sg TEXT,sgn TEXT,sgt INTEGER,created INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS sp(id TEXT PRIMARY KEY,name TEXT,cu TEXT,cfg TEXT,owner TEXT,created INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS spm(tok TEXT PRIMARY KEY,sid TEXT,name TEXT,title TEXT,role TEXT,created INTEGER)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS spi(code TEXT PRIMARY KEY,sid TEXT,title TEXT,created INTEGER,exp INTEGER,used INTEGER DEFAULT 0)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS spr(sid TEXT,id TEXT,u INTEGER,m INTEGER,data TEXT,PRIMARY KEY(sid,id))'),
 env.DB.prepare('CREATE INDEX IF NOT EXISTS spr_u ON spr(sid,u)'),
 env.DB.prepare('CREATE TABLE IF NOT EXISTS spp(endpoint TEXT PRIMARY KEY,sid TEXT,tz TEXT,last TEXT,created INTEGER)')]);
 for(const q of ["ALTER TABLE spm ADD COLUMN salt TEXT","ALTER TABLE spm ADD COLUMN hash TEXT"]){try{await env.DB.prepare(q).run()}catch(e){}}
 for(const q of ["ALTER TABLE companies ADD COLUMN status TEXT DEFAULT 'active'","ALTER TABLE companies ADD COLUMN prof TEXT","ALTER TABLE companies ADD COLUMN reason TEXT","ALTER TABLE companies ADD COLUMN decided INTEGER","ALTER TABLE companies ADD COLUMN plan TEXT","ALTER TABLE companies ADD COLUMN exp INTEGER","ALTER TABLE companies ADD COLUMN act INTEGER","ALTER TABLE users ADD COLUMN last INTEGER"]){try{await env.DB.prepare(q).run()}catch(e){}}
 try{const m=await env.DB.prepare("SELECT v FROM kv WHERE k='mig_trial'").first();if(!m){await env.DB.prepare("UPDATE companies SET plan='essai',exp=? WHERE COALESCE(status,'active')='active' AND plan IS NULL AND exp IS NULL").bind(Date.now()+30*864e5).run();await env.DB.prepare("INSERT INTO kv(k,v) VALUES('mig_trial','1')").run()}}catch(e){}
 ready=true}
const OWNER_H='66eb66f05706277c641a942820508634dd13dd404cd2a6ed3f356b65bab03fd1';
const isOwner=async u=>!!u&&u.role==='admin'&&await sha('o:'+String(u.email||'').toLowerCase())===OWNER_H;
const pubUser=u=>({id:u.id,name:u.name,email:u.email,role:u.role,active:u.active});
const pubOwn=async u=>({...pubUser(u),owner:await isOwner(u)});
async function newSession(env,u){const t=rnd(32),th=await sha(t);await env.DB.prepare('INSERT INTO sessions(th,uid,cid,exp) VALUES(?,?,?,?)').bind(th,u.id,u.cid,Date.now()+30*864e5).run();return t}
async function auth(env,req){const h=req.headers.get('authorization')||'';const t=h.startsWith('Bearer ')?h.slice(7):'';if(!t)return null;
 const s=await env.DB.prepare('SELECT uid,cid,exp FROM sessions WHERE th=?').bind(await sha(t)).first();if(!s||s.exp<Date.now())return null;
 const u=await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(s.uid).first();return u&&u.active?u:null}
async function tooMany(env,k){const f=await env.DB.prepare('SELECT n,until FROM fails WHERE k=?').bind(k).first();return !!(f&&f.until>Date.now())}
async function failed(env,k){const f=await env.DB.prepare('SELECT n FROM fails WHERE k=?').bind(k).first();const n=(f?f.n:0)+1;const until=n>=5?Date.now()+60000:0;await env.DB.prepare('INSERT INTO fails(k,n,until) VALUES(?,?,?) ON CONFLICT(k) DO UPDATE SET n=?,until=?').bind(k,n>=5?0:n,until,n>=5?0:n,until).run()}
const okMail=e=>/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
const okPw=p=>typeof p==='string'&&p.length>=20&&p.length<=200;
async function mkUser(env,cid,name,email,role,pw){const salt=rnd(12),id=uid();await env.DB.prepare('INSERT INTO users(id,cid,email,name,role,salt,hash,active,created) VALUES(?,?,?,?,?,?,?,1,?)').bind(id,cid,email,name,role,salt,await sha(salt+':'+pw),Date.now()).run();return {id,cid,email,name,role,active:1}}
const allowed=(u,col)=>COLS.includes(col)&&(ALLOW[u.role]===null||ALLOW[u.role].includes(col));
const canWrite=(u,col)=>allowed(u,col)&&(u.role!=='prestataire'||['ops','groups','pl','pr','prc'].includes(col));

/* ===== Notifications push (rappels quotidiens à 7 h, heure de chaque personne) ===== */
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const u8=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
async function vapid(env){let r=await env.DB.prepare("SELECT v FROM kv WHERE k='vapid'").first();if(r)return JSON.parse(r.v);
 const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign']);const jwk=await crypto.subtle.exportKey('jwk',kp.privateKey);const pub=b64u(await crypto.subtle.exportKey('raw',kp.publicKey));
 const v={jwk,pub};await env.DB.prepare("INSERT OR IGNORE INTO kv(k,v) VALUES('vapid',?)").bind(JSON.stringify(v)).run();r=await env.DB.prepare("SELECT v FROM kv WHERE k='vapid'").first();return JSON.parse(r.v)}
async function sendPush(env,endpoint){const v=await vapid(env);const key=await crypto.subtle.importKey('jwk',v.jwk,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const enc=o=>b64u(new TextEncoder().encode(JSON.stringify(o)));const head=enc({typ:'JWT',alg:'ES256'})+'.'+enc({aud:new URL(endpoint).origin,exp:Math.floor(Date.now()/1000)+43200,sub:'mailto:mokee@users.noreply.github.com'});
 const sig=b64u(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,new TextEncoder().encode(head)));
 return fetch(endpoint,{method:'POST',headers:{TTL:'43200',Urgency:'high','Content-Length':'0',Authorization:'vapid t='+head+'.'+sig+', k='+v.pub}})}
const lday=(tz,now)=>{try{const p=Object.fromEntries(new Intl.DateTimeFormat('en-CA',{timeZone:tz,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',hour12:false}).formatToParts(now).map(x=>[x.type,x.value]));return{day:p.year+'-'+p.month+'-'+p.day,hour:parseInt(p.hour)%24}}catch(e){return lday('UTC',now)}};
function pending(u,rows){let n=0;const t=lday('UTC',new Date()).day;for(const r of rows){if(!allowed(u,r.col)||!visible(u,r.col,r.data))continue;let d;try{d=JSON.parse(r.data)}catch(e){continue}
 if(r.col==='pl'&&!d.done)n++;else if(r.col==='ops'&&d.type==='urgence'&&!d.done&&!(d.tv==='ec'&&String(d.tp)==='100'))n++;else if(r.col==='tasks'&&!d.done&&d.date&&d.date<=t)n++}return n}
async function daily(env,force){await init(env);const now=new Date();const subs=(await env.DB.prepare('SELECT p.endpoint,p.cid,p.uid,p.tz,p.last,u.role,u.id,u.active FROM push p JOIN users u ON u.id=p.uid').all()).results||[];const cache={};let sent=0;
 for(const s of subs){if(sent>=45)break;if(!s.active)continue;const L=lday(s.tz||'UTC',now);if(!force&&(L.hour!==7||s.last===L.day))continue;
  if(!cache[s.cid])cache[s.cid]=(await env.DB.prepare("SELECT col,data FROM records WHERE cid=? AND del=0 AND col IN ('pl','ops','tasks')").bind(s.cid).all()).results||[];
  if(!pending({id:s.uid,role:s.role},cache[s.cid]))continue;
  try{const r=await sendPush(env,s.endpoint);sent++;if(r.status===404||r.status===410)await env.DB.prepare('DELETE FROM push WHERE endpoint=?').bind(s.endpoint).run();else await env.DB.prepare('UPDATE push SET last=? WHERE endpoint=?').bind(L.day,s.endpoint).run()}catch(e){}}
 return sent+await spDaily(env,force,now,sent)}

function spAl(items,cfg,td){const A=[];const rap=Number(cfg.rap)||30,rec=Number(cfg.rec)||7,day=864e5,T=Date.parse(td+'T00:00:00Z');const it=items.filter(x=>!x.del);const cs=it.filter(x=>x.k==='c'),vs=it.filter(x=>x.k==='v');
 for(const c of cs){const pv=vs.filter(v=>v.c===c.id);const paid=pv.reduce((s,v)=>s+(Number(v.a)||0),0);if((Number(c.a)||0)-paid<=0)continue;const last=pv.reduce((s,v)=>Math.max(s,Date.parse(v.d+'T00:00:00Z')||0),Date.parse(c.d+'T00:00:00Z')||0);if(T-last>=rap*day)A.push(1)}
 const ex=it.filter(x=>x.k==='d'||x.k==='m');if(ex.length){const last=ex.reduce((s,x)=>Math.max(s,Date.parse(x.d+'T00:00:00Z')||0),0);if(T-last>=rec*day)A.push(1)}
 if(it.some(x=>x.k==='r'&&x.st==='attente'))A.push(1);return A.length}
async function spDaily(env,force,now,sent0){let sent=0;const subs=(await env.DB.prepare('SELECT endpoint,sid,tz,last FROM spp LIMIT 400').all()).results||[];const cache={};
 for(const s of subs){if(sent0+sent>=45)break;const L=lday(s.tz||'UTC',now);if(!force&&(L.hour!==7||s.last===L.day))continue;
  if(cache[s.sid]===undefined){const sp=await env.DB.prepare('SELECT cfg FROM sp WHERE id=?').bind(s.sid).first();let cfg={};try{cfg=JSON.parse((sp&&sp.cfg)||'{}')}catch(e){}
   const rows=(await env.DB.prepare('SELECT data FROM spr WHERE sid=?').bind(s.sid).all()).results||[];const items=rows.map(r=>{try{return JSON.parse(r.data)}catch(e){return null}}).filter(Boolean);cache[s.sid]=sp?spAl(items,cfg,L.day):0}
  if(!cache[s.sid])continue;
  try{const r=await sendPush(env,s.endpoint);sent++;if(r.status===404||r.status===410)await env.DB.prepare('DELETE FROM spp WHERE endpoint=?').bind(s.endpoint).run();else await env.DB.prepare('UPDATE spp SET last=? WHERE endpoint=?').bind(L.day,s.endpoint).run()}catch(e){}}
 return sent}
async function logA(env,act,cid,cname,info){try{await env.DB.prepare('INSERT INTO audit(id,ts,act,cid,cname,info) VALUES(?,?,?,?,?,?)').bind(uid(),Date.now(),act,cid||'',cname||'',String(info||'').slice(0,300)).run()}catch(e){}}
async function mail(env,to,subject,text){if(!env.RESEND_KEY||!to)return false;try{const r=await fetch('https://api.resend.com/emails',{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+env.RESEND_KEY},body:JSON.stringify({from:env.MAIL_FROM||'Mokee-Admin <onboarding@resend.dev>',to:[to],subject,text})});return r.ok}catch(e){return false}}
const DAY=864e5;
const TDEF={cur:'USD',pay:'',tiers:[[5,15],[15,35],[30,60],[50,100],[100,180],[0,500]]};
async function getTar(env){try{const r=await env.DB.prepare("SELECT v FROM kv WHERE k='tariffs'").first();if(r){const t=JSON.parse(r.v);if(t&&Array.isArray(t.tiers)&&t.tiers.length)return{cur:String(t.cur||'USD').slice(0,5),pay:String(t.pay||'').slice(0,600),tiers:t.tiers}}}catch(e){}return TDEF}
function tierOf(n,T){const a=T.tiers;let prev=0;for(let i=0;i<a.length;i++){const m=a[i][0];if(m===0||n<=m)return{i,min:prev+1,max:m,price:a[i][1],label:m===0?'Plus de '+prev+' utilisateurs (premium)':(prev+1)+' à '+m+' utilisateurs'};prev=m}const l=a[a.length-1];return{i:a.length-1,min:prev+1,max:0,price:l[1],label:'Premium'}}
async function catOf(env,cid){try{const r=await env.DB.prepare('SELECT prof FROM companies WHERE id=?').bind(cid).first();const p=JSON.parse((r&&r.prof)||'{}');return /^[a-z0-9_]{2,30}$/.test(p.cat||'')?p.cat:'immo'}catch(e){return 'immo'}}
async function priceFor(env,cid){const T=await getTar(env),n=((await env.DB.prepare('SELECT COUNT(*) n FROM users WHERE cid=? AND active=1').bind(cid).first())||{n:1}).n||1;const t=tierOf(n,T);return{n,tier:t.label,price:t.price,cur:T.cur,pay:T.pay}}
async function exportCo(env,id){const c=await env.DB.prepare('SELECT id,name,status,plan,exp,created FROM companies WHERE id=?').bind(id).first();const us=(await env.DB.prepare('SELECT name,email,role,active,created FROM users WHERE cid=?').bind(id).all()).results||[];const rs=(await env.DB.prepare('SELECT col,id,data FROM records WHERE cid=? AND del=0 LIMIT 50000').bind(id).all()).results||[];const o={};rs.forEach(r=>{let d=r.data;try{d=JSON.parse(r.data)}catch(e){}(o[r.col]=o[r.col]||[]).push(d)});return{app:'Mokee-Admin',exported:new Date().toISOString(),company:c,users:us,data:o}}
async function notifyOwner(env){const rows=(await env.DB.prepare("SELECT p.endpoint,u.email,u.role FROM push p JOIN users u ON u.id=p.uid WHERE u.role='admin' LIMIT 40").all()).results||[];let n=0;for(const s of rows){if(n>=8)break;if(!await isOwner(s))continue;try{const r=await sendPush(env,s.endpoint);n++;if(r.status===404||r.status===410)await env.DB.prepare('DELETE FROM push WHERE endpoint=?').bind(s.endpoint).run()}catch(e){}}}
function visible(u,col,data){if(u.role!=='prestataire')return true;if(col==='prg'||col==='team'||col==='biens')return true;try{const d=JSON.parse(data);return d&&d.uid===u.id}catch(e){return false}}
export default{async scheduled(ev,env,ctx){ctx.waitUntil(daily(env,false))},
async fetch(req,env){
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:CORS});
 if(!env.DB)return ERR('Base D1 non liée : ajoutez la liaison DB dans les paramètres du Worker.',500);
 try{await init(env);const url=new URL(req.url),p=url.pathname.replace(/\/+$/,'')||'/';
if(req.method==='GET'&&p==='/pricing')return J(await getTar(env));
 if(req.method==='GET'&&p==='/')return J({ok:true,service:'mokee-sync',v:62,owner:true});
 let b={};if(req.method==='POST'){const t=await req.text();if(t.length>6e6)return ERR('Requête trop volumineuse',413);try{b=JSON.parse(t||'{}')}catch(e){return ERR('Requête invalide')}}
 if(p==='/company'&&req.method==='POST'){const name=String(b.company||'').trim().slice(0,120),uname=String(b.name||'').trim().slice(0,120),email=String(b.email||'').trim().toLowerCase(),P=(b.prof&&typeof b.prof==='object')?b.prof:{};
  const need=k=>String(P[k]||'').trim();
  if(!name)return ERR('Écrivez le nom de l’entreprise');if(!uname)return ERR('Écrivez le nom du représentant');if(!okMail(email))return ERR('Adresse e-mail invalide');if(!okPw(b.pw))return ERR('Mot de passe invalide');
  if(!/^[a-z0-9_]{2,30}$/.test(need('cat')))return ERR('Choisissez votre catégorie d’activité');if(!need('tel'))return ERR('Le numéro de téléphone est obligatoire');
  const ex=await env.DB.prepare('SELECT u.id uid,u.cid,c.status FROM users u JOIN companies c ON c.id=u.cid WHERE u.email=?').bind(email).first();
  if(ex&&ex.status==='rejected'){await env.DB.prepare('DELETE FROM users WHERE cid=?').bind(ex.cid).run();await env.DB.prepare('DELETE FROM companies WHERE id=?').bind(ex.cid).run()}
  else if(ex)return ERR(ex.status==='pending'?'Une demande est déjà en attente avec cette adresse.':'Un compte existe déjà avec cette adresse.',409);
  const prof={};for(const k of Object.keys(P).slice(0,40)){const v=String(P[k]==null?'':P[k]);if(k.startsWith('ph_')){if(v.length>480000)return ERR('Une photo est trop volumineuse. Réessayez avec une photo plus légère.');if(v&&!/^data:image\/(jpeg|png|webp);base64,/.test(v))continue}prof[k]=v.slice(0,k.startsWith('ph_')?480000:300)}
  const cid=uid(),ref='MK-'+rnd(3).toUpperCase(),rec=rnd(8).toUpperCase().replace(/(.{4})/g,'$1-').slice(0,-1);prof.ref=ref;
  await env.DB.prepare("INSERT INTO companies(id,name,rec,seq,created,status,prof) VALUES(?,?,?,0,?,'pending',?)").bind(cid,name,await sha(rec),Date.now(),JSON.stringify(prof)).run();
  await mkUser(env,cid,uname,email,'admin',b.pw);try{await notifyOwner(env)}catch(e){}await logA(env,'inscription',cid,name,'Dossier '+ref);await mail(env,email,'Mokee-Admin : votre inscription est bien reçue','Bonjour,\n\nVotre inscription pour l’entreprise '+name+' est enregistrée (dossier '+ref+').\nVous aurez accès à votre espace une fois votre dossier traité. L’équipe de l’administration vous enverra la confirmation.\n\nMokee-Admin');return J({pending:true,ref,recovery:rec,company:{id:cid,name}})}
 if(p==='/company/status'&&req.method==='POST'){const email=String(b.email||'').trim().toLowerCase();const r=await env.DB.prepare('SELECT c.status,c.name,c.reason FROM users u JOIN companies c ON c.id=u.cid WHERE u.email=? AND u.role=?').bind(email,'admin').first();if(!r)return ERR('Aucune demande trouvée avec cette adresse.',404);return J({status:r.status||'active',name:r.name,reason:r.reason||''})}
 if(p.startsWith('/platform/')&&req.method==='POST'){let pfOk=false;const pm=await auth(env,req);if(pm&&await isOwner(pm))pfOk=true;
  if(!pfOk){if(!env.ADMIN_KEY)return ERR('La clé d’administration n’est pas configurée sur le service.',503);const k='pf';if(await tooMany(env,k))return ERR('Trop de tentatives. Réessayez dans une minute.',429);
  if(await sha('k:'+String(b.key||''))!==await sha('k:'+env.ADMIN_KEY)){await failed(env,k);return ERR('Clé incorrecte.',401)}}
  if(p==='/platform/pending'){const r=await env.DB.prepare("SELECT COUNT(*) n FROM companies WHERE status='pending'").first();return J({pending:r?r.n:0})}
  if(p==='/platform/list'){const T0=await getTar(env);const rows=(await env.DB.prepare("SELECT c.id,c.name,c.status,c.created,c.decided,c.reason,c.prof,(SELECT name FROM users WHERE cid=c.id AND role='admin' LIMIT 1) aname,(SELECT email FROM users WHERE cid=c.id AND role='admin' LIMIT 1) amail,(SELECT COUNT(*) FROM users WHERE cid=c.id) nusers,c.plan,c.exp,c.act,(SELECT COUNT(*) FROM users WHERE cid=c.id AND active=1) nact,(SELECT MAX(last) FROM users WHERE cid=c.id) lastlog FROM companies c ORDER BY CASE c.status WHEN 'pending' THEN 0 ELSE 1 END,c.created DESC LIMIT 200").all()).results||[];
   return J({list:rows.map(r=>{let pr={};try{pr=JSON.parse(r.prof||'{}')}catch(e){}const ph=Object.keys(pr).filter(x=>x.startsWith('ph_')&&pr[x]);ph.forEach(x=>delete pr[x]);return{id:r.id,name:r.name,status:r.status||'active',created:r.created,decided:r.decided,reason:r.reason||'',aname:r.aname,amail:r.amail,nusers:r.nusers,nact:r.nact,price:tierOf(r.nact||1,T0).price,tier:tierOf(r.nact||1,T0).label,cur:T0.cur,plan:r.plan||'',exp:r.exp||0,act:r.act||0,lastlog:r.lastlog||0,prof:pr,photos:ph}})})}
  if(p==='/platform/doc'){const r=await env.DB.prepare('SELECT prof FROM companies WHERE id=?').bind(String(b.id||'')).first();let pr={};try{pr=JSON.parse((r&&r.prof)||'{}')}catch(e){}const o={};Object.keys(pr).filter(x=>x.startsWith('ph_')&&pr[x]).forEach(x=>o[x]=pr[x]);return J({photos:o})}
  if(p==='/platform/decide'){const id=String(b.id||''),ok=!!b.approve;const r=await env.DB.prepare('SELECT id,name,plan,exp FROM companies WHERE id=?').bind(id).first();if(!r)return ERR('Entreprise introuvable',404);const st=ok?'active':(b.suspend?'suspended':'rejected'),why=ok?'':String(b.reason||'').slice(0,300);await env.DB.prepare('UPDATE companies SET status=?,reason=?,decided=? WHERE id=?').bind(st,why,Date.now(),id).run();if(st==='suspended')await env.DB.prepare('DELETE FROM sessions WHERE uid IN (SELECT id FROM users WHERE cid=?)').bind(id).run();
   if(ok&&!r.plan&&!r.exp)await env.DB.prepare("UPDATE companies SET plan='essai',exp=? WHERE id=?").bind(Date.now()+30*DAY,id).run();
   await logA(env,st==='active'?'validation':st==='suspended'?'suspension':'refus',id,r.name,why);
   const am=await env.DB.prepare("SELECT email FROM users WHERE cid=? AND role='admin' ORDER BY created LIMIT 1").bind(id).first();let sent=false;if(am){const T=st==='active'?['Mokee-Admin : votre entreprise est validée','Bonjour,\n\nVotre entreprise '+r.name+' est validée. Vous pouvez vous connecter avec votre adresse e-mail et votre mot de passe.\n\nMokee-Admin']:st==='suspended'?['Mokee-Admin : accès suspendu','Bonjour,\n\nL’accès de votre entreprise '+r.name+' est suspendu'+(why?' : '+why:'')+'. Contactez l’administration.\n\nMokee-Admin']:['Mokee-Admin : demande non acceptée','Bonjour,\n\nVotre demande pour l’entreprise '+r.name+' n’a pas été acceptée'+(why?' : '+why:'')+'.\n\nMokee-Admin'];sent=await mail(env,am.email,T[0],T[1])}
   return J({ok:true,mailed:sent})}
  if(p==='/platform/tariffs'){if(b.set){const tiers=(Array.isArray(b.tiers)?b.tiers:[]).slice(0,10).map(x=>[Math.max(0,Math.floor(Number(x[0])||0)),Math.max(0,Number(x[1])||0)]);if(!tiers.length||tiers[tiers.length-1][0]!==0)return ERR('Le dernier palier doit être illimité.');for(let i=1;i<tiers.length-1;i++)if(tiers[i][0]<=tiers[i-1][0])return ERR('Les paliers doivent être croissants.');const T={cur:String(b.cur||'USD').trim().slice(0,5)||'USD',pay:String(b.pay||'').slice(0,600),tiers};await env.DB.prepare("INSERT INTO kv(k,v) VALUES('tariffs',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(T)).run();await logA(env,'tarifs','','Toutes','Mise à jour des tarifs')}return J(await getTar(env))}
  if(p==='/platform/plan'){const id=String(b.id||''),r=await env.DB.prepare('SELECT id,name,exp FROM companies WHERE id=?').bind(id).first();if(!r)return ERR('Entreprise introuvable',404);const plan=['essai','standard','illimite'].includes(b.plan)?b.plan:'standard';let exp=null;if(plan!=='illimite'){const d=b.months?Math.max(1,Math.min(120,Math.floor(Number(b.months))))*30:Math.max(1,Math.min(3650,Number(b.days)||30));exp=Math.max(Date.now(),r.exp||0)+d*DAY}await env.DB.prepare('UPDATE companies SET plan=?,exp=? WHERE id=?').bind(plan,exp,id).run();await logA(env,b.amount?'paiement':'abonnement',id,r.name,(b.amount?'Paiement '+Number(b.amount)+' · ':'')+plan+(exp?' jusqu’au '+new Date(exp).toISOString().slice(0,10):' sans limite'));return J({ok:true,plan,exp:exp||0})}
  if(p==='/platform/company'){const id=String(b.id||''),c=await env.DB.prepare('SELECT id,name,status,plan,exp,act,created FROM companies WHERE id=?').bind(id).first();if(!c)return ERR('Entreprise introuvable',404);const us=(await env.DB.prepare('SELECT name,email,role,active,last FROM users WHERE cid=? ORDER BY created').bind(id).all()).results||[];const cols=(await env.DB.prepare('SELECT col,COUNT(*) n,SUM(LENGTH(data)) sz FROM records WHERE cid=? AND del=0 GROUP BY col').bind(id).all()).results||[];return J({company:c,users:us,cols,total:cols.reduce((s,x)=>s+x.n,0),bytes:cols.reduce((s,x)=>s+(x.sz||0),0)})}
  if(p==='/platform/audit'){const r=(await env.DB.prepare('SELECT ts,act,cname,info FROM audit ORDER BY ts DESC LIMIT 150').all()).results||[];return J({list:r})}
  if(p==='/platform/announces'){const r=(await env.DB.prepare('SELECT id,ts,title,body,exp FROM announces ORDER BY ts DESC LIMIT 50').all()).results||[];return J({list:r})}
  if(p==='/platform/announce'){const title=String(b.title||'').trim().slice(0,120),body=String(b.body||'').trim().slice(0,1000);if(!title||!body)return ERR('Titre et message requis');const days=Math.max(1,Math.min(90,Number(b.days)||14));await env.DB.prepare('INSERT INTO announces(id,ts,title,body,exp) VALUES(?,?,?,?,?)').bind(uid(),Date.now(),title,body,Date.now()+days*DAY).run();await logA(env,'annonce','','Toutes',title);return J({ok:true})}
  if(p==='/platform/announce/del'){await env.DB.prepare('DELETE FROM announces WHERE id=?').bind(String(b.id||'')).run();return J({ok:true})}
  if(p==='/platform/stats'){const g=async q=>((await env.DB.prepare(q).first())||{n:0}).n||0;const now=Date.now();const mo=(await env.DB.prepare("SELECT created FROM companies WHERE created>?").bind(now-190*DAY).all()).results||[];const months={};for(let i=5;i>=0;i--){const d=new Date(now);d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()-i);months[d.toISOString().slice(0,7)]=0}mo.forEach(x=>{const k=new Date(x.created).toISOString().slice(0,7);if(k in months)months[k]++});
   return J({companies:await g('SELECT COUNT(*) n FROM companies'),pending:await g("SELECT COUNT(*) n FROM companies WHERE status='pending'"),active:await g("SELECT COUNT(*) n FROM companies WHERE status='active'"),users:await g('SELECT COUNT(*) n FROM users'),records:await g('SELECT COUNT(*) n FROM records WHERE del=0'),bytes:await g('SELECT SUM(LENGTH(data)) n FROM records WHERE del=0'),act30:await g('SELECT COUNT(*) n FROM companies WHERE act>'+(now-30*DAY)),exp7:await g("SELECT COUNT(*) n FROM companies WHERE status='active' AND exp>0 AND exp<"+(now+7*DAY)),months})}
  if(p==='/platform/export'){return J(await exportCo(env,String(b.id||'')))}
  return ERR('Introuvable',404)}
 if(p==='/login'&&req.method==='POST'){const email=String(b.email||'').trim().toLowerCase();const k='l:'+email;if(await tooMany(env,k))return ERR('Trop de tentatives. Réessayez dans une minute.',429);
  const u=await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();if(!u||!u.active||u.hash!==await sha(u.salt+':'+String(b.pw||''))){await failed(env,k);return ERR('Adresse e-mail ou mot de passe incorrect.',401)}
  const c=await env.DB.prepare('SELECT id,name,status,reason,plan,exp FROM companies WHERE id=?').bind(u.cid).first();if(c&&c.status==='active'&&c.exp&&c.exp<Date.now()&&!await isOwner(u)){const pf=await priceFor(env,c.id);return J({error:'Votre période d’essai ou votre abonnement est terminé. Tarif de votre palier ('+pf.tier+') : '+pf.price+' '+pf.cur+' par mois.'+(pf.pay?' Pour payer : '+pf.pay:' Contactez l’administration pour régler et rouvrir l’accès.'),expired:true,price:pf.price,cur:pf.cur,pay:pf.pay},403)};if(c&&c.status==='pending')return J({error:'Votre inscription est en attente de validation. L’équipe d’administration vous enverra la confirmation quand votre dossier aura été traité.',pending:true},403);if(c&&c.status==='suspended')return J({error:'L’accès de votre entreprise est suspendu'+(c.reason?' : '+c.reason:'')+'. Contactez l’administration.',suspended:true},403);if(c&&c.status==='rejected')return J({error:'Votre demande d’inscription n’a pas été acceptée'+(c.reason?' : '+c.reason:'')+'. Contactez l’administration.',rejected:true},403);await env.DB.prepare('UPDATE users SET last=? WHERE id=?').bind(Date.now(),u.id).run();return J({token:await newSession(env,u),user:await pubOwn(u),company:{id:c.id,name:c.name,plan:c.plan||'',exp:c.exp||0,cat:await catOf(env,c.id)}})}
 if(p==='/reset'&&req.method==='POST'){const email=String(b.email||'').trim().toLowerCase(),k='r:'+email;if(await tooMany(env,k))return ERR('Trop de tentatives. Réessayez dans une minute.',429);if(!okPw(b.pw))return ERR('Mot de passe invalide');
  const u=await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();const c=u?await env.DB.prepare('SELECT rec FROM companies WHERE id=?').bind(u.cid).first():null;
  if(!u||u.role!=='admin'||!c||c.rec!==await sha(String(b.recovery||'').trim().toUpperCase())){await failed(env,k);return ERR('Code de récupération incorrect.',401)}
  const salt=rnd(12);await env.DB.prepare('UPDATE users SET salt=?,hash=? WHERE id=?').bind(salt,await sha(salt+':'+b.pw),u.id).run();await env.DB.prepare('DELETE FROM sessions WHERE uid=?').bind(u.id).run();return J({ok:true})}

 /* ---- page publique de signature (demande journalière) : accès par lien secret ---- */
 if(p==='/share/get'&&req.method==='POST'||p==='/share/sign'&&req.method==='POST'){const tok=String(b.tok||'');if(!/^[0-9a-f]{32}$/.test(tok))return ERR('Lien invalide',404);const k='s:'+tok;if(await tooMany(env,k))return ERR('Trop de tentatives.',429);
  const r=await env.DB.prepare('SELECT * FROM shares WHERE tok=?').bind(tok).first();if(!r){await failed(env,k);return ERR('Lien introuvable ou expiré.',404)}
  let doc={};try{doc=JSON.parse(r.data)}catch(e){}
  if(p==='/share/sign'&&!r.sgt){const sg=String(b.sig||''),nm=String(b.name||'').trim().slice(0,120);if(!/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(sg)||sg.length>300000)return ERR('Signature invalide');if(!nm)return ERR('Écrivez votre nom');
   await env.DB.prepare('UPDATE shares SET sg=?,sgn=?,sgt=? WHERE tok=? AND sgt IS NULL').bind(sg,nm,Date.now(),tok).run();r.sg=sg;r.sgn=nm;r.sgt=Date.now()}
  if(!r.sgt)return J({ok:true,signed:false,meta:{ent:doc.ent||'',titre:doc.titre||'',date:doc.date||'',don:doc.don||''}});
  return J({ok:true,signed:true,doc,sg:r.sg,sgn:r.sgn,sgt:r.sgt})}

 /* ---- espaces de suivi partagés : accès par jeton de membre (sans compte pour les invités) ---- */
 if(p.startsWith('/sp/')&&req.method==='POST'){
  const mem=async()=>{const t=String(b.tok||'');if(!/^[0-9a-f]{32}$/.test(t))return null;const m=await env.DB.prepare('SELECT * FROM spm WHERE tok=?').bind(t).first();return m||null};
  const meta=async sid=>{const s=await env.DB.prepare('SELECT id,name,cu,cfg FROM sp WHERE id=?').bind(sid).first();let cfg={};try{cfg=JSON.parse((s&&s.cfg)||'{}')}catch(e){}return s?{id:s.id,name:s.name,cu:s.cu,cfg}:null};
  const mems=async sid=>((await env.DB.prepare('SELECT tok,name,title,role,created FROM spm WHERE sid=? ORDER BY created').bind(sid).all()).results||[]).map(x=>({mid:x.tok.slice(0,8),name:x.name,title:x.title,role:x.role,created:x.created}));
  if(p==='/sp/create'){const am=await auth(env,req);if(!am)return ERR('Connectez-vous à votre compte pour créer un espace.',401);if(am.role!=='admin')return ERR('Seul l’administrateur de l’entreprise peut créer un espace.',403);const name=String(b.name||'').trim().slice(0,120);if(!name)return ERR('Écrivez le nom de l’espace');
   const n=((await env.DB.prepare("SELECT COUNT(*) n FROM sp WHERE owner=?").bind(am.id).first())||{n:0}).n;if(n>=30)return ERR('Limite de 30 espaces atteinte.');
   const sid=rnd(8),tok=rnd(16),cu=['USD','CDF','EUR'].includes(b.cu)?b.cu:'USD';await env.DB.prepare('INSERT INTO sp(id,name,cu,cfg,owner,created) VALUES(?,?,?,?,?,?)').bind(sid,name,cu,'{}',am.id,Date.now()).run();
   await env.DB.prepare('INSERT INTO spm(tok,sid,name,title,role,created) VALUES(?,?,?,?,?,?)').bind(tok,sid,String(b.me||am.name||'').slice(0,80),'Propriétaire','owner',Date.now()).run();return J({sid,tok,space:await meta(sid)})}
  if(p==='/sp/join'){const code=String(b.code||'').toLowerCase();if(!/^[0-9a-f]{16}$/.test(code))return ERR('Invitation invalide',404);const k='i:'+code;if(await tooMany(env,k))return ERR('Trop de tentatives.',429);
   const iv=await env.DB.prepare('SELECT * FROM spi WHERE code=?').bind(code).first();if(!iv){await failed(env,k);return ERR('Invitation introuvable.',404)}if(iv.exp<Date.now())return ERR('Invitation expirée. Demandez un nouveau lien.',410);
   const name=String(b.name||'').trim().slice(0,80);if(!name)return ERR('Écrivez votre nom');const n=((await env.DB.prepare('SELECT COUNT(*) n FROM spm WHERE sid=?').bind(iv.sid).first())||{n:0}).n;if(n>=12)return ERR('Nombre maximal de personnes atteint.');
   const pw=String(b.pw||'');if(pw.length<6||pw.length>200)return ERR('Choisissez un mot de passe d’au moins 6 caractères.');if(await env.DB.prepare('SELECT 1 x FROM spm WHERE sid=? AND lower(name)=lower(?)').bind(iv.sid,name).first())return ERR('Ce nom est déjà utilisé dans cet espace. Ajoutez votre prénom ou une initiale.');const salt=rnd(12),tok=rnd(16);await env.DB.prepare('INSERT INTO spm(tok,sid,name,title,role,created,salt,hash) VALUES(?,?,?,?,?,?,?,?)').bind(tok,iv.sid,name,iv.title||'Invité','member',Date.now(),salt,await sha(salt+':'+pw)).run();await env.DB.prepare('UPDATE spi SET used=used+1 WHERE code=?').bind(code).run();
   return J({sid:iv.sid,tok,name,title:iv.title||'Invité',space:await meta(iv.sid)})}
  if(p==='/sp/login'){const sid=String(b.sid||''),nm=String(b.name||'').trim(),pw=String(b.pw||'');const k='sl:'+sid+':'+nm.toLowerCase();if(await tooMany(env,k))return ERR('Trop de tentatives. Réessayez dans une minute.',429);
   const m0=await env.DB.prepare("SELECT * FROM spm WHERE sid=? AND lower(name)=lower(?) AND role='member'").bind(sid,nm).first();
   if(!m0||!m0.hash||m0.hash!==await sha(m0.salt+':'+pw)){await failed(env,k);return ERR('Nom ou mot de passe incorrect.',401)}
   const tok=rnd(16);await env.DB.prepare('UPDATE spm SET tok=? WHERE tok=?').bind(tok,m0.tok).run();return J({tok,name:m0.name,title:m0.title,space:await meta(sid)})}
  if(p==='/sp/preview'){const code=String(b.code||'').toLowerCase();if(!/^[0-9a-f]{16}$/.test(code))return ERR('Invitation invalide',404);const iv=await env.DB.prepare('SELECT sid,title,exp FROM spi WHERE code=?').bind(code).first();if(!iv)return ERR('Invitation introuvable.',404);if(iv.exp<Date.now())return ERR('Invitation expirée.',410);const s=await meta(iv.sid);return J({name:s.name,title:iv.title})}
  const m=await mem();if(!m)return ERR('Accès refusé ou retiré.',403);
  if(p==='/sp/invite'){if(m.role!=='owner')return ERR('Réservé au propriétaire.',403);const title=String(b.title||'').trim().slice(0,80)||'Invité';const code=rnd(8);await env.DB.prepare('INSERT INTO spi(code,sid,title,created,exp) VALUES(?,?,?,?,?)').bind(code,m.sid,title,Date.now(),Date.now()+14*DAY).run();return J({code})}
  if(p==='/sp/revoke'){if(m.role!=='owner')return ERR('Réservé au propriétaire.',403);const mid=String(b.mid||'');const t=(await env.DB.prepare("SELECT tok,role FROM spm WHERE sid=? AND substr(tok,1,8)=?").bind(m.sid,mid).first());if(!t||t.role==='owner')return ERR('Introuvable');await env.DB.prepare('DELETE FROM spm WHERE tok=?').bind(t.tok).run();return J({ok:true,members:await mems(m.sid)})}
  if(p==='/sp/leave'){if(m.role==='owner')return ERR('Le propriétaire ne peut pas quitter son espace.');await env.DB.prepare('DELETE FROM spm WHERE tok=?').bind(m.tok).run();return J({ok:true})}
  if(p==='/sp/delete'){if(m.role!=='owner')return ERR('Réservé au propriétaire.',403);for(const q of ['spm','spr','spi','spp'])await env.DB.prepare('DELETE FROM '+q+' WHERE sid=?').bind(m.sid).run();await env.DB.prepare('DELETE FROM sp WHERE id=?').bind(m.sid).run();return J({ok:true})}
  if(p==='/sp/push'){const ep=String(b.endpoint||'');if(!/^https:\/\//.test(ep)||ep.length>1000)return ERR('Abonnement invalide');await env.DB.prepare('INSERT OR REPLACE INTO spp(endpoint,sid,tz,last,created) VALUES(?,?,?,?,?)').bind(ep,m.sid,String(b.tz||'UTC').slice(0,60),'',Date.now()).run();return J({ok:true})}
  if(p==='/sp/sync'){const now=Date.now();const items=Array.isArray(b.items)?b.items.slice(0,500):[];let n=((await env.DB.prepare('SELECT COUNT(*) n FROM spr WHERE sid=?').bind(m.sid).first())||{n:0}).n;
   if(m.role==='owner'&&b.meta&&typeof b.meta==='object'){const nm=String(b.meta.name||'').trim().slice(0,120),cfg=JSON.stringify(b.meta.cfg&&typeof b.meta.cfg==='object'?b.meta.cfg:{}).slice(0,2000);if(nm)await env.DB.prepare('UPDATE sp SET name=?,cfg=? WHERE id=?').bind(nm,cfg,m.sid).run()}
   const gr=new Set();if(m.role==='member'){const qs=(await env.DB.prepare("SELECT data FROM spr WHERE sid=? AND data LIKE '%\"k\":\"q\"%' LIMIT 500").bind(m.sid).all()).results||[];for(const r of qs){try{const q=JSON.parse(r.data);if(q.k==='q'&&q.st==='ok'&&String(q.by||'')===m.name&&!q.del)gr.add(q.w)}catch(e){}}}
   let i=0;for(const it of items){if(!it||typeof it!=='object'||!/^[0-9a-z]{4,24}$/.test(String(it.id||'')))continue;
    const o=await env.DB.prepare('SELECT m,data FROM spr WHERE sid=? AND id=?').bind(m.sid,it.id).first();
    if(m.role==='member'){let ok0=0;if(it.k==='q'){if(o)continue;it.st='attente';it.by=m.name;delete it.rb;delete it.rt;ok0=1}else if(it.k==='r'){if(o)continue;it.st='attente';it.by=m.name;ok0=1}else if(gr.has(it.k)){if(o){let od={};try{od=JSON.parse(o.data)}catch(e){}if(od.k!==it.k||od.by!==m.name)continue}it.by=m.name;ok0=1}if(!ok0)continue}
    const s=JSON.stringify(it);if(s.length>90000)continue;const mm=Math.floor(Number(it.m)||now);
    if(o&&o.m>mm)continue;if(!o&&n>=30000)continue;if(!o)n++;
    await env.DB.prepare('INSERT OR REPLACE INTO spr(sid,id,u,m,data) VALUES(?,?,?,?,?)').bind(m.sid,it.id,now+(i++),mm,s).run()}
   const since=Math.max(0,Number(b.since)||0);let rows=(await env.DB.prepare('SELECT u,data FROM spr WHERE sid=? AND u>=? ORDER BY u LIMIT 2000').bind(m.sid,since).all()).results||[];let more=false,tt=Date.now();{let sz=0,k=0;for(;k<rows.length;k++){sz+=rows[k].data.length;if(sz>2500000&&k>0)break}if(k<rows.length){tt=rows[k-1].u+1;rows=rows.slice(0,k);more=true}}if(!more&&rows.length>=2000){tt=rows[rows.length-1].u+1;more=true}
   return J({t:tt,more,items:rows.map(r=>{try{return JSON.parse(r.data)}catch(e){return null}}).filter(Boolean),space:await meta(m.sid),members:await mems(m.sid),me:{name:m.name,title:m.title,role:m.role}})}
  return ERR('Introuvable',404)}
 const me=await auth(env,req);if(!me)return ERR('Session expirée. Reconnectez-vous.',401);
 if(p==='/share/create'&&req.method==='POST'){if(!canWrite(me,'dj'))return ERR('Non autorisé',403);const d=b.doc&&typeof b.doc==='object'?b.doc:null,did=String(b.did||'');if(!d||!did||did.length>64)return ERR('Demande invalide');const s=JSON.stringify(d);if(s.length>400000)return ERR('Demande trop volumineuse');
  const o=await env.DB.prepare('SELECT tok FROM shares WHERE cid=? AND did=?').bind(me.cid,did).first();if(o){await env.DB.prepare('UPDATE shares SET data=? WHERE tok=? AND sgt IS NULL').bind(s,o.tok).run();return J({tok:o.tok})}
  const tok=rnd(16);await env.DB.prepare('INSERT INTO shares(tok,cid,did,data,created) VALUES(?,?,?,?,?)').bind(tok,me.cid,did,s,Date.now()).run();return J({tok})}
 if(p==='/me')return J({user:await pubOwn(me),company:{...await env.DB.prepare('SELECT id,name,plan,exp FROM companies WHERE id=?').bind(me.cid).first(),...await priceFor(env,me.cid),cat:await catOf(env,me.cid)}});
 if(p==='/announces'){const r=(await env.DB.prepare('SELECT id,ts,title,body FROM announces WHERE exp>? ORDER BY ts DESC LIMIT 5').bind(Date.now()).all()).results||[];return J({list:r})}
 if(p==='/export'){if(me.role!=='admin')return ERR('Réservé à l’administrateur de l’entreprise.',403);await logA(env,'export',me.cid,'',me.email);return J(await exportCo(env,me.cid))}
 if(p==='/pw'&&req.method==='POST'){if(me.hash!==await sha(me.salt+':'+String(b.old||'')))return ERR('Ancien mot de passe incorrect.',401);if(!okPw(b.pw))return ERR('Mot de passe invalide');const salt=rnd(12);await env.DB.prepare('UPDATE users SET salt=?,hash=? WHERE id=?').bind(salt,await sha(salt+':'+b.pw),me.id).run();return J({ok:true})}
 if(p==='/users'){if(me.role!=='admin')return ERR('Réservé à l’administrateur de l’entreprise.',403);
  if(req.method==='GET'){const r=await env.DB.prepare('SELECT id,name,email,role,active FROM users WHERE cid=? ORDER BY created').bind(me.cid).all();return J({users:r.results})}
  const name=String(b.name||'').trim().slice(0,120),email=String(b.email||'').trim().toLowerCase(),role=String(b.role||'');if(!name||!okMail(email)||!ROLES.includes(role)||role==='admin')return ERR('Nom, e-mail et rôle valides requis');if(!okPw(b.pw))return ERR('Mot de passe invalide');
  if(await env.DB.prepare('SELECT 1 x FROM users WHERE email=?').bind(email).first())return ERR('Un compte existe déjà avec cette adresse.',409);return J({user:pubUser(await mkUser(env,me.cid,name,email,role,b.pw))})}
 if(p==='/users/pw'&&req.method==='POST'){if(me.role!=='admin')return ERR('Réservé à l’administrateur.',403);if(!okPw(b.pw))return ERR('Mot de passe invalide');const u=await env.DB.prepare('SELECT * FROM users WHERE id=? AND cid=?').bind(String(b.id||''),me.cid).first();if(!u)return ERR('Utilisateur introuvable',404);
  const salt=rnd(12);await env.DB.prepare('UPDATE users SET salt=?,hash=? WHERE id=?').bind(salt,await sha(salt+':'+b.pw),u.id).run();await env.DB.prepare('DELETE FROM sessions WHERE uid=?').bind(u.id).run();return J({ok:true})}
 if(p==='/users/active'&&req.method==='POST'){if(me.role!=='admin')return ERR('Réservé à l’administrateur.',403);const u=await env.DB.prepare('SELECT * FROM users WHERE id=? AND cid=?').bind(String(b.id||''),me.cid).first();if(!u||u.id===me.id)return ERR('Action impossible');
  await env.DB.prepare('UPDATE users SET active=? WHERE id=?').bind(b.active?1:0,u.id).run();if(!b.active)await env.DB.prepare('DELETE FROM sessions WHERE uid=?').bind(u.id).run();return J({ok:true})}
 if(p==='/users/delete'&&req.method==='POST'){if(me.role!=='admin')return ERR('Réservé à l’administrateur.',403);const u=await env.DB.prepare('SELECT * FROM users WHERE id=? AND cid=?').bind(String(b.id||''),me.cid).first();if(!u||u.id===me.id||u.role==='admin')return ERR('Action impossible');
  await env.DB.prepare('DELETE FROM sessions WHERE uid=?').bind(u.id).run();await env.DB.prepare('DELETE FROM users WHERE id=?').bind(u.id).run();return J({ok:true})}
 if(p==='/push/key')return J({key:(await vapid(env)).pub});
 if(p==='/push/sub'&&req.method==='POST'){const ep=String(b.endpoint||'');if(!/^https:\/\//.test(ep)||ep.length>1000)return ERR('Abonnement invalide');await env.DB.prepare('INSERT OR REPLACE INTO push(endpoint,cid,uid,tz,last,created) VALUES(?,?,?,?,?,?)').bind(ep,me.cid,me.id,String(b.tz||'UTC').slice(0,60),'',Date.now()).run();return J({ok:true})}
 if(p==='/push/unsub'&&req.method==='POST'){await env.DB.prepare('DELETE FROM push WHERE endpoint=? AND uid=?').bind(String(b.endpoint||''),me.id).run();return J({ok:true})}
 if(p==='/push/test'&&req.method==='POST'){const subs=(await env.DB.prepare('SELECT endpoint FROM push WHERE uid=?').bind(me.id).all()).results||[];let ok=0;for(const s of subs){try{const r=await sendPush(env,s.endpoint);if(r.status===404||r.status===410)await env.DB.prepare('DELETE FROM push WHERE endpoint=?').bind(s.endpoint).run();else if(r.status<300)ok++}catch(e){}}return J({sent:ok,subs:subs.length})}
 if(p==='/logout'&&req.method==='POST'){const t=(req.headers.get('authorization')||'').slice(7);await env.DB.prepare('DELETE FROM sessions WHERE th=?').bind(await sha(t)).run();return J({ok:true})}
 if(p==='/sync'&&req.method==='POST'){const since=Number(b.since)||0,ch=Array.isArray(b.changes)?b.changes.slice(0,300):[];if(ch.length)await env.DB.prepare('UPDATE companies SET act=? WHERE id=?').bind(Date.now(),me.cid).run();const rejected=[];const ok=[];
  for(const c of ch){if(!c||!canWrite(me,c.col)||!c.id||typeof c.id!=='string'||c.id.length>64){rejected.push(c&&c.id);continue}
   if(c.del){if(me.role==='prestataire'){const o=await env.DB.prepare('SELECT data FROM records WHERE cid=? AND col=? AND id=? AND del=0').bind(me.cid,c.col,c.id).first();if(o&&!visible(me,c.col,o.data)){rejected.push(c.id);continue}}ok.push({col:c.col,id:c.id,data:'',del:1});continue}let d=c.data;if(!d||typeof d!=='object'){rejected.push(c.id);continue}if(me.role==='prestataire'){const o=await env.DB.prepare('SELECT data FROM records WHERE cid=? AND col=? AND id=? AND del=0').bind(me.cid,c.col,c.id).first();if(o&&!visible(me,c.col,o.data)){rejected.push(c.id);continue}d.uid=me.id}const s=JSON.stringify(d);if(s.length>400000){rejected.push(c.id);continue}
   if(me.role==='prestataire'){const old=await env.DB.prepare('SELECT data FROM records WHERE cid=? AND col=? AND id=? AND del=0').bind(me.cid,c.col,c.id).first();if(old&&!visible(me,c.col,old.data)){rejected.push(c.id);continue}}
   ok.push({col:c.col,id:c.id,data:s,del:0})}
  let seq=null;if(ok.length){const r=await env.DB.prepare('UPDATE companies SET seq=seq+? WHERE id=? RETURNING seq').bind(ok.length,me.cid).first();seq=r.seq-ok.length;
   await env.DB.batch(ok.map((o,i)=>env.DB.prepare('INSERT INTO records(cid,col,id,data,u,del) VALUES(?,?,?,?,?,?) ON CONFLICT(cid,col,id) DO UPDATE SET data=?,u=?,del=?').bind(me.cid,o.col,o.id,o.data,seq+i+1,o.del,o.data,seq+i+1,o.del)))}
  const rows=(await env.DB.prepare('SELECT col,id,data,del,u FROM records WHERE cid=? AND u>? ORDER BY u LIMIT 400').bind(me.cid,since).all()).results;
  const out=[];let cursor=since;for(const r of rows){cursor=r.u;if(!allowed(me,r.col))continue;if(r.del){out.push({col:r.col,id:r.id,del:1});continue}if(!visible(me,r.col,r.data))continue;out.push({col:r.col,id:r.id,data:JSON.parse(r.data)})}
  const top=await env.DB.prepare('SELECT seq FROM companies WHERE id=?').bind(me.cid).first();return J({changes:out,cursor,more:cursor<(top?top.seq:0),rejected})}
 return ERR('Introuvable',404)}catch(e){return ERR('Erreur du service : '+(e&&e.message||e),500)}}};
