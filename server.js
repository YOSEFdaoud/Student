const express=require('express'),fs=require('fs'),path=require('path'),crypto=require('crypto'),bcrypt=require('bcryptjs'),multer=require('multer');
const DIR=process.env.DATA_DIR||path.join(__dirname,'data'),UP=path.join(DIR,'uploads'),FILE=path.join(DIR,'db.json');
fs.mkdirSync(UP,{recursive:true});
let D={subjects:{},items:{},sched:{},settings:{},accounts:{},sessions:{},blobs:{},news:{},progress:{},chat:[],meta:{maxDevices:2,blocked:[]}};
try{D={...D,...JSON.parse(fs.readFileSync(FILE,'utf8'))}}catch(e){}
const save=()=>{const t=FILE+'.tmp';fs.writeFileSync(t,JSON.stringify(D));fs.renameSync(t,FILE)};
if(!D.meta.admin){const u=(process.env.ADMIN_USER||'admin').toLowerCase();let p=process.env.ADMIN_PASS;if(!p){p=crypto.randomBytes(6).toString('hex');console.log('ADMIN_PASS not set. Temporary admin password:',p)}D.meta.admin={u,h:bcrypt.hashSync(p,10)};save()}
const app=express();app.set('trust proxy',1);app.use(express.json({limit:'2mb'}));
app.use((q,s,n)=>{s.set({'X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin','X-Frame-Options':'SAMEORIGIN'});n()});
const fail=(s,c,m)=>s.status(c).json({error:m}),rnd=n=>crypto.randomBytes(n).toString('hex'),TTL=30*864e5;
const has=(o,k)=>Object.prototype.hasOwnProperty.call(o,k),get=(c,id)=>has(D[c],id)?D[c][id]:null;
function newUid(){const used=new Set(Object.values(D.accounts).map(a=>a.uid));for(let n=0;n<400;n++){const v=String(1000+crypto.randomInt(9000));if(!used.has(v))return v}for(let n=1000;n<10000;n++)if(!used.has(String(n)))return String(n);return null}
const byUid=u=>Object.keys(D.accounts).find(k=>D.accounts[k].uid===String(u));
for(const u in D.accounts)if(!D.accounts[u].uid)D.accounts[u].uid=newUid();save();
const ck=r=>Object.fromEntries((r.headers.cookie||'').split(';').map(x=>x.trim().split('=')).filter(x=>x[0]).map(([k,...v])=>[k,v.join('=')]));
function sess(q){const t=ck(q).sid,s=t&&has(D.sessions,t)&&D.sessions[t];if(!s)return null;
 if(Date.now()-s.last>TTL||(s.role==='student'&&(!D.accounts[s.uid]||D.accounts[s.uid].active===false))){delete D.sessions[t];save();return null}
 if(Date.now()-s.last>6e4){s.last=Date.now();save()}return s}
const need=r=>(q,s,n)=>{const x=sess(q);if(!x)return fail(s,401,'سجّل الدخول');if(r&&x.role!==r)return fail(s,403,'غير مسموح');q.s=x;n()};
const devName=u=>(/Windows/.test(u)?'Windows':/Android/.test(u)?'Android':/iPhone|iPad/.test(u)?'iOS':/Mac/.test(u)?'macOS':/Linux/.test(u)?'Linux':'جهاز')+' • '+(/Edg\//.test(u)?'Edge':/OPR\//.test(u)?'Opera':/Chrome\//.test(u)?'Chrome':/Firefox\//.test(u)?'Firefox':/Safari\//.test(u)?'Safari':'متصفح');
const kick=uid=>{for(const t in D.sessions)if(D.sessions[t].uid===uid)delete D.sessions[t]};
function open(q,s,uid,role,name,did){for(const t in D.sessions){const x=D.sessions[t];if(x.uid===uid&&x.did===did)delete D.sessions[t]}
 const t=rnd(24);D.sessions[t]={id:rnd(4),uid,role,name,did,dev:devName(q.headers['user-agent']||''),ip:q.ip,created:Date.now(),last:Date.now()};save();
 s.setHeader('Set-Cookie',`sid=${t}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${TTL/1000}${q.secure?'; Secure':''}`)}
const tries={},limited=q=>{const k=q.ip,n=Date.now();tries[k]=(tries[k]||[]).filter(t=>n-t<9e5);if(tries[k].length>=15)return true;tries[k].push(n);return false};
const blocked=did=>D.meta.blocked.some(b=>b.did===did);
function devOk(uid,did){const ds=new Set(Object.values(D.sessions).filter(x=>x.uid===uid).map(x=>x.did));return ds.has(did)||ds.size<(D.meta.maxDevices||2)}
const did=b=>String(b.did||'').slice(0,64);
app.post('/api/signup',(q,s)=>{if(limited(q))return fail(s,429,'محاولات كتير، استنى شوية');
 const{name,u,p}=q.body||{};if(!name||!/^[a-z0-9_]{3,20}$/.test(u||'')||String(p||'').length<6)return fail(s,400,'بيانات غير صحيحة');
 if(blocked(did(q.body)))return fail(s,403,'هذا الجهاز محظور');
 if(has(D.accounts,u)||u===D.meta.admin.u)return fail(s,409,'اسم المستخدم مستخدم');
 D.accounts[u]={uid:newUid(),name:String(name).slice(0,60),h:bcrypt.hashSync(p,10),active:true,c:Date.now()};open(q,s,u,'student',D.accounts[u].name,did(q.body));s.json({role:'student',id:u,name:D.accounts[u].name})});
app.post('/api/login',(q,s)=>{if(limited(q))return fail(s,429,'محاولات كتير، استنى شوية');
 const u=String(q.body.u||'').toLowerCase(),p=String(q.body.p||''),d=did(q.body);
 if(blocked(d))return fail(s,403,'هذا الجهاز محظور');
 if(u===D.meta.admin.u){if(!bcrypt.compareSync(p,D.meta.admin.h))return fail(s,401,'كلمة المرور غلط');open(q,s,'admin','admin','الأدمن',d);return s.json({role:'admin'})}
 const a=get('accounts',u);if(!a)return fail(s,404,'الحساب غير موجود، أنشئ حساب أولًا');
 if(!bcrypt.compareSync(p,a.h))return fail(s,401,'كلمة المرور غلط');if(a.active===false)return fail(s,403,'الحساب موقوف');
 if(!devOk(u,d))return fail(s,403,`وصلت للحد الأقصى من الأجهزة (${D.meta.maxDevices}). اطلب من الأدمن.`);
 open(q,s,u,'student',a.name,d);s.json({role:'student',id:u,name:a.name})});
app.post('/api/logout',(q,s)=>{delete D.sessions[ck(q).sid];save();s.setHeader('Set-Cookie','sid=; Path=/; Max-Age=0');s.json({ok:1})});
app.get('/api/me',need(),(q,s)=>s.json(q.s.role==='admin'?{role:'admin'}:{role:'student',id:q.s.uid,name:q.s.name}));
app.get('/api/site',(q,s)=>{const x=D.settings.site||{};s.json({name:x.name,tagline:x.tagline,color:x.color,logo:x.logo,banner:x.banner})});
const COL=['subjects','items','sched','settings','accounts','news'],ID=/^[\w-]{1,40}$/;
const pub=(c,id,o)=>c==='accounts'?{id,uid:o.uid,name:o.name,avatar:o.avatar,active:o.active!==false,c:o.c}:{id,...o};
const clean=b=>{const o={...b};delete o.id;delete o.h;return o};
app.get('/api/d/:c',need(),(q,s)=>{const c=q.params.c;if(!COL.includes(c))return fail(s,404,'');let ids=Object.keys(D[c]);if(c==='accounts'&&q.s.role!=='admin')ids=ids.filter(i=>i===q.s.uid);s.json(ids.map(i=>pub(c,i,D[c][i])))});
app.get('/api/d/:c/:id',need(),(q,s)=>{const{c,id}=q.params,o=COL.includes(c)&&get(c,id);if(!o||(c==='accounts'&&q.s.role!=='admin'&&id!==q.s.uid))return fail(s,404,'');s.json(pub(c,id,o))});
const okw=q=>COL.includes(q.params.c)&&ID.test(q.params.id);
app.put('/api/d/:c/:id',need('admin'),(q,s)=>{const{c,id}=q.params;if(!okw(q)||c==='accounts'||typeof q.body!=='object')return fail(s,400,'طلب غير صالح');D[c][id]=clean(q.body);save();s.json({ok:1})});
app.patch('/api/d/:c/:id',need('admin'),(q,s)=>{const{c,id}=q.params;if(!okw(q))return fail(s,400,'طلب غير صالح');const o=get(c,id);if(!o)return fail(s,404,'');
 if(c==='accounts'){o.active=!!q.body.active;if(!o.active)kick(id)}else D[c][id]={...o,...clean(q.body)};save();s.json({ok:1})});
function rmBlob(id){if(id&&has(D.blobs,id)){fs.unlink(path.join(UP,id),()=>{});delete D.blobs[id]}}
app.delete('/api/d/:c/:id',need('admin'),(q,s)=>{const{c,id}=q.params;if(!okw(q))return fail(s,400,'طلب غير صالح');const o=get(c,id);if(o){if(c==='items')rmBlob(o.aid);if(c==='subjects')rmBlob(o.img);if(c==='items')for(const u in D.progress)delete D.progress[u][id];if(c==='accounts'){kick(id);rmBlob(o.avatar);delete D.progress[id]}delete D[c][id];save()}s.json({ok:1})});
const up=multer({dest:path.join(DIR,'tmp'),limits:{fileSize:(+process.env.MAX_UPLOAD_MB||500)*1048576}});
app.post('/api/upload',need('admin'),up.single('f'),(q,s)=>{const f=q.file;if(!f)return fail(s,400,'لا يوجد ملف');
 if(!/^(image\/(png|jpe?g|gif|webp|avif)|video\/|application\/pdf)/.test(f.mimetype)){fs.unlinkSync(f.path);return fail(s,400,'نوع الملف غير مسموح')}
 const id=rnd(12);fs.renameSync(f.path,path.join(UP,id));D.blobs[id]={type:f.mimetype};save();s.json({id,url:'/_blob/'+id})});
app.get('/_blob/:id',(q,s)=>{const b=get('blobs',q.params.id);if(!b)return s.sendStatus(404);if(!b.type.startsWith('image/')&&!sess(q))return s.sendStatus(401);
 s.type(b.type);s.set('Content-Security-Policy','sandbox');s.sendFile(path.join(UP,q.params.id))});
const A=need('admin');
app.get('/api/admin/sessions',A,(q,s)=>s.json({max:D.meta.maxDevices,blocked:D.meta.blocked,sessions:Object.values(D.sessions).map(x=>({id:x.id,uid:x.uid,role:x.role,name:x.name,dev:x.dev,ip:x.ip,last:x.last,me:x.id===q.s.id})).sort((a,b)=>b.last-a.last)}));
app.post('/api/admin/kill',A,(q,s)=>{const t=Object.keys(D.sessions).find(k=>D.sessions[k].id===q.body.id),x=D.sessions[t];
 if(x){if(q.body.block&&x.role!=='admin'&&x.did&&!blocked(x.did))D.meta.blocked.push({did:x.did,name:x.name,dev:x.dev,at:Date.now()});delete D.sessions[t];save()}s.json({ok:1})});
app.post('/api/admin/unblock',A,(q,s)=>{D.meta.blocked=q.body.did==='all'?[]:D.meta.blocked.filter(b=>b.did!==q.body.did);save();s.json({ok:1})});
app.post('/api/admin/max',A,(q,s)=>{D.meta.maxDevices=Math.min(50,Math.max(1,+q.body.max||2));save();s.json({ok:1})});
app.post('/api/admin/reset',A,(q,s)=>{const a=get('accounts',q.body.id);if(!a||String(q.body.p||'').length<6)return fail(s,400,'بيانات غير صحيحة');a.h=bcrypt.hashSync(q.body.p,10);kick(q.body.id);save();s.json({ok:1})});
app.post('/api/admin/creds',A,(q,s)=>{const u=String(q.body.u||'').toLowerCase(),p=String(q.body.p||'');if(!/^[a-z0-9_]{3,20}$/.test(u)||p.length<8)return fail(s,400,'بيانات غير صحيحة');D.meta.admin={u,h:bcrypt.hashSync(p,10)};save();s.json({ok:1})});
const upA=multer({dest:path.join(DIR,'tmp'),limits:{fileSize:2*1048576}});
app.post('/api/me/avatar',need('student'),upA.single('f'),(q,s)=>{const f=q.file;if(!f)return fail(s,400,'لا يوجد ملف');
 if(!/^image\/(png|jpe?g|gif|webp|avif)$/.test(f.mimetype)){fs.unlinkSync(f.path);return fail(s,400,'اختر صورة')}
 const a=D.accounts[q.s.uid],id=rnd(12);rmBlob(a.avatar);fs.renameSync(f.path,path.join(UP,id));D.blobs[id]={type:f.mimetype};a.avatar=id;save();s.json({id})});
app.post('/api/me/password',need('student'),(q,s)=>{if(limited(q))return fail(s,429,'محاولات كتير');const a=D.accounts[q.s.uid],{old,p}=q.body||{};
 if(!bcrypt.compareSync(String(old||''),a.h))return fail(s,401,'كلمة المرور الحالية غلط');if(String(p||'').length<6)return fail(s,400,'كلمة المرور الجديدة قصيرة');
 a.h=bcrypt.hashSync(p,10);const me=ck(q).sid;for(const t in D.sessions)if(D.sessions[t].uid===q.s.uid&&t!==me)delete D.sessions[t];save();s.json({ok:1})});
app.get('/api/progress',need('student'),(q,s)=>s.json(D.progress[q.s.uid]||{}));
app.post('/api/progress',need('student'),(q,s)=>{const{item,done,score}=q.body||{};if(!get('items',item))return fail(s,404,'');const p=D.progress[q.s.uid]=D.progress[q.s.uid]||{};
 if(done){p[item]={t:Date.now()};if(score)p[item].score=String(score).slice(0,10)}else delete p[item];save();s.json({ok:1})});
const lastMsg={};
app.get('/api/chat',need(),(q,s)=>{const on=D.meta.chatOn!==false;s.json({on,msgs:on||q.s.role==='admin'?D.chat.slice(-100):[]})});
app.post('/api/chat',need(),(q,s)=>{const x=q.s;if(D.meta.chatOn===false&&x.role!=='admin')return fail(s,403,'الشات مقفول');
 const t=String(q.body.text||'').trim().slice(0,500);if(!t)return fail(s,400,'');const n=Date.now();if(n-(lastMsg[x.uid]||0)<800)return fail(s,429,'ببطء شوية');lastMsg[x.uid]=n;
 const a=x.role==='student'?D.accounts[x.uid]:null;D.meta.seq=(D.meta.seq||0)+1;
 D.chat.push({id:D.meta.seq,uid:x.uid,name:a?a.name:'الأدمن',avatar:a&&a.avatar,role:x.role,text:t,t:n});if(D.chat.length>300)D.chat.splice(0,D.chat.length-300);save();s.json({ok:1})});
app.delete('/api/admin/chat/:id',A,(q,s)=>{D.chat=D.chat.filter(m=>m.id!==+q.params.id);save();s.json({ok:1})});
app.post('/api/admin/chat',A,(q,s)=>{if('on' in q.body)D.meta.chatOn=!!q.body.on;if(q.body.clear)D.chat=[];save();s.json({ok:1})});
app.get('/api/admin/student/:uid',A,(q,s)=>{const id=byUid(q.params.uid);if(!id)return fail(s,404,'لا يوجد طالب بهذا الـ UID');const a=D.accounts[id];
 s.json({id,uid:a.uid,name:a.name,avatar:a.avatar,active:a.active!==false,c:a.c,progress:D.progress[id]||{},sessions:Object.values(D.sessions).filter(x=>x.uid===id).map(x=>({id:x.id,dev:x.dev,ip:x.ip,last:x.last}))})});
app.post('/api/admin/student',A,(q,s)=>{const id=byUid(q.body.uid);if(!id)return fail(s,404,'غير موجود');const a=D.accounts[id],b=q.body;
 if(typeof b.name==='string'&&b.name.trim())a.name=b.name.trim().slice(0,60);
 if('active' in b){a.active=!!b.active;if(!a.active)kick(id)}
 if(b.removeAvatar){rmBlob(a.avatar);delete a.avatar}
 if(b.resetProgress)delete D.progress[id];
 if(b.kick)kick(id);save();s.json({ok:1})});
app.use((e,q,s,n)=>fail(s,400,e.code==='LIMIT_FILE_SIZE'?'الملف أكبر من الحد المسموح':'حدث خطأ'));
app.use(express.static(path.join(__dirname,'public')));
app.listen(process.env.PORT||3000,()=>console.log('Running on port',process.env.PORT||3000));
