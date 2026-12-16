/* Mokee-Admin : service en ligne (Cloudflare Worker + base D1)
   Liaison requise : une base D1 liée au Worker sous le nom de variable  DB
   Les tables sont créées automatiquement au premier appel. Aucun secret à ajouter. */
const CORS={'access-control-allow-origin':'*','access-control-allow-headers':'content-type,authorization','access-control-allow-methods':'GET,POST,OPTIONS','access-control-max-age':'86400'};
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json; charset=utf-8',...CORS}});
const ERR=(m,s=400)=>J({error:m},s);
const ROLES=['admin','cadre','responsable','prestataire'];
const ALLOW={admin:null,cadre:null,
 responsable:['ops','groups','pl','pr','prg','prc','gn','gs','ge','team','plans','contacts','tasks','fourn','biens'],
 prestataire:['ops','groups','pl','pr','prg','prc','team','biens']};
const COLS=['ops','groups','pl','bo','biens','contacts','tasks','fourn','plans','cais','dv','pay','edl','arc','pr','prg','prc','gn','gs','ge','team'];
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
 env.DB.prepare('CREATE TABLE IF NOT EXISTS fails(k TEXT PRIMARY KEY,n INTEGER,until INTEGER)')]);
 ready=true}
const pubUser=u=>({id:u.id,name:u.name,email:u.email,role:u.role,active:u.active});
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
function visible(u,col,data){if(u.role!=='prestataire')return true;if(col==='prg'||col==='team'||col==='biens')return true;try{const d=JSON.parse(data);return d&&d.uid===u.id}catch(e){return false}}
export default{async fetch(req,env){
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:CORS});
 if(!env.DB)return ERR('Base D1 non liée : ajoutez la liaison DB dans les paramètres du Worker.',500);
 try{await init(env);const url=new URL(req.url),p=url.pathname.replace(/\/+$/,'')||'/';
 if(req.method==='GET'&&p==='/')return J({ok:true,service:'mokee-sync'});
 let b={};if(req.method==='POST'){const t=await req.text();if(t.length>6e6)return ERR('Requête trop volumineuse',413);try{b=JSON.parse(t||'{}')}catch(e){return ERR('Requête invalide')}}
 if(p==='/company'&&req.method==='POST'){const name=String(b.company||'').trim().slice(0,120),uname=String(b.name||'').trim().slice(0,120),email=String(b.email||'').trim().toLowerCase();
  if(!name)return ERR('Écrivez le nom de l’entreprise');if(!uname)return ERR('Écrivez votre nom');if(!okMail(email))return ERR('Adresse e-mail invalide');if(!okPw(b.pw))return ERR('Mot de passe invalide');
  if(await env.DB.prepare('SELECT 1 x FROM users WHERE email=?').bind(email).first())return ERR('Un compte existe déjà avec cette adresse.',409);
  const cid=uid(),rec=rnd(8).toUpperCase().replace(/(.{4})/g,'$1-').slice(0,-1);await env.DB.prepare('INSERT INTO companies(id,name,rec,seq,created) VALUES(?,?,?,0,?)').bind(cid,name,await sha(rec),Date.now()).run();
  const u=await mkUser(env,cid,uname,email,'admin',b.pw);return J({token:await newSession(env,u),user:pubUser(u),company:{id:cid,name},recovery:rec})}
 if(p==='/login'&&req.method==='POST'){const email=String(b.email||'').trim().toLowerCase();const k='l:'+email;if(await tooMany(env,k))return ERR('Trop de tentatives. Réessayez dans une minute.',429);
  const u=await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();if(!u||!u.active||u.hash!==await sha(u.salt+':'+String(b.pw||''))){await failed(env,k);return ERR('Adresse e-mail ou mot de passe incorrect.',401)}
  const c=await env.DB.prepare('SELECT id,name FROM companies WHERE id=?').bind(u.cid).first();return J({token:await newSession(env,u),user:pubUser(u),company:c})}
 if(p==='/reset'&&req.method==='POST'){const email=String(b.email||'').trim().toLowerCase(),k='r:'+email;if(await tooMany(env,k))return ERR('Trop de tentatives. Réessayez dans une minute.',429);if(!okPw(b.pw))return ERR('Mot de passe invalide');
  const u=await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();const c=u?await env.DB.prepare('SELECT rec FROM companies WHERE id=?').bind(u.cid).first():null;
  if(!u||u.role!=='admin'||!c||c.rec!==await sha(String(b.recovery||'').trim().toUpperCase())){await failed(env,k);return ERR('Code de récupération incorrect.',401)}
  const salt=rnd(12);await env.DB.prepare('UPDATE users SET salt=?,hash=? WHERE id=?').bind(salt,await sha(salt+':'+b.pw),u.id).run();await env.DB.prepare('DELETE FROM sessions WHERE uid=?').bind(u.id).run();return J({ok:true})}
 const me=await auth(env,req);if(!me)return ERR('Session expirée. Reconnectez-vous.',401);
 if(p==='/me')return J({user:pubUser(me),company:await env.DB.prepare('SELECT id,name FROM companies WHERE id=?').bind(me.cid).first()});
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
 if(p==='/logout'&&req.method==='POST'){const t=(req.headers.get('authorization')||'').slice(7);await env.DB.prepare('DELETE FROM sessions WHERE th=?').bind(await sha(t)).run();return J({ok:true})}
 if(p==='/sync'&&req.method==='POST'){const since=Number(b.since)||0,ch=Array.isArray(b.changes)?b.changes.slice(0,300):[];const rejected=[];const ok=[];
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
