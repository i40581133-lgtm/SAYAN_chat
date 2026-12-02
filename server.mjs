import http from 'node:http';
import {randomBytes,createHash,scrypt as scryptCb,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {db} from './db.mjs';
const scrypt=promisify(scryptCb), PORT=Number(process.env.PORT||3000), HOST=process.env.HOST||'127.0.0.1';
const PUBLIC_ORIGIN=process.env.PUBLIC_ORIGIN?new URL(process.env.PUBLIC_ORIGIN).origin:null;
const secure=PUBLIC_ORIGIN?.startsWith('https:')||false, TTL=7*86400000;
if(!PUBLIC_ORIGIN&&!['127.0.0.1','localhost','::1'].includes(HOST))throw new Error('Set PUBLIC_ORIGIN for non-loopback hosting.');
const MAX_CLIENTS=100, clients=new Set(), limits=new Map();
const sha=t=>createHash('sha256').update(t).digest('hex');
const nickKey=n=>n.normalize('NFKC').toLowerCase();
const userView=u=>({id:u.id,nick:u.nick,bio:u.bio,tiktok:u.tiktok,admin:!!u.admin});
const cookie=(token,age)=>`navoi_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${secure?'; Secure':''}`;
function session(req){const token=(req.headers.cookie||'').match(/(?:^|;\s*)navoi_session=([a-f0-9]{64})(?:;|$)/)?.[1];if(!token)return null;return db.prepare('SELECT users.*,sessions.token,sessions.expires FROM sessions JOIN users ON users.id=sessions.user_id WHERE token=? AND expires>? AND banned=0').get(sha(token),Date.now())||null;}
function headers(res){res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");if(secure)res.setHeader('Strict-Transport-Security','max-age=31536000');}
function json(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data));}
function fail(status,message){throw Object.assign(new Error(message),{status});}
function sameOrigin(req){const origin=req.headers.origin;const host=req.headers.host;return !!origin && origin===(PUBLIC_ORIGIN||`http://${host}`)&&req.headers['sec-fetch-site']!=='cross-site';}
function rate(key,max,ms){const now=Date.now();let v=limits.get(key);if(!v||v.until<=now){if(limits.size>=10000)fail(429,'Слишком много запросов.');v={n:0,until:now+ms};limits.set(key,v);}if(++v.n>max)fail(429,'Слишком много запросов. Попробуй позже.');}
async function body(req){if(!String(req.headers['content-type']).startsWith('application/json'))fail(415,'Требуется JSON.');let n=0,parts=[];for await(const chunk of req){n+=chunk.length;if(n>8192)fail(413,'Запрос слишком большой.');parts.push(chunk);}try{const b=JSON.parse(Buffer.concat(parts));if(!b||typeof b!=='object'||Array.isArray(b))throw 0;return b;}catch{fail(400,'Некорректный запрос.');}}
async function hashPassword(password){const salt=randomBytes(16);const key=await scrypt(password,salt,64);return salt.toString('hex')+':'+key.toString('hex');}
async function checkPassword(password,stored){const [salt,key]=stored.split(':');return timingSafeEqual(await scrypt(password,Buffer.from(salt,'hex'),64),Buffer.from(key,'hex'));}
function sendEvent(c,event,data){if(c.res.destroyed||c.res.writableEnded||c.res.writableLength>65536){c.res.destroy();return;}c.res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);}
function broadcast(event,data){for(const c of clients)sendEvent(c,event,data);}
function online(){const ids=[...new Set([...clients].map(c=>c.id))];return ids.map(id=>db.prepare('SELECT id,nick,bio,tiktok,admin FROM users WHERE id=? AND banned=0').get(id)).filter(Boolean).map(userView);}
function publishOnline(){broadcast('online',online());}
function closeSessions(predicate){for(const c of clients)if(predicate(c)){clients.delete(c);c.res.end();}publishOnline();}
function addMessage(user,nick,text,bot=0){const created=Date.now();const {lastInsertRowid}=db.prepare('INSERT INTO messages(user_id,nick,text,created,bot) VALUES(?,?,?,?,?)').run(user,nick,text,created,bot);const msg={id:Number(lastInsertRowid),user_id:user,nick,text,created,bot:!!bot};broadcast('message',msg);return msg;}
const bad=/(ху[ейи]|пизд|бля[дт]|ебан|ебат|заеб|уеб|сук[аи])/giu;
const staticFiles=new Map(['/','/index.html','/style.css','/app.js'].map(p=>[p,{data:readFileSync(fileURLToPath(new URL('./public/'+(p==='/'?'index.html':p.slice(1)),import.meta.url))),type:p.endsWith('.css')?'text/css':p.endsWith('.js')?'text/javascript':'text/html'}]));
let authInFlight=0;
const server=http.createServer(async(req,res)=>{headers(res);try{
 if(!PUBLIC_ORIGIN&&!/^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(req.headers.host||''))fail(403,'Недопустимый адрес сервера.');
 const url=new URL(req.url,'http://localhost'), p=url.pathname, method=req.method;
 if(method==='GET'&&staticFiles.has(p)){const f=staticFiles.get(p);res.writeHead(200,{'Content-Type':f.type+'; charset=utf-8','Cache-Control':'no-cache'});return res.end(f.data);}
 if(method==='GET'&&p==='/health')return json(res,200,{ok:true});
 if(!p.startsWith('/api/'))return json(res,404,{error:'Не найдено.'});
 if(method==='POST'&&!sameOrigin(req))fail(403,'Недопустимый источник запроса.');
 if(method==='POST'&&(p==='/api/register'||p==='/api/login')){
  rate('auth:'+req.socket.remoteAddress,20,60000);const b=await body(req),nick=typeof b.nick==='string'?b.nick.trim().normalize('NFKC'):'',password=b.password;
  if(!/^[\p{L}\p{N}_-]{2,20}$/u.test(nick)||typeof password!=='string'||password.length<8||password.length>128)fail(400,'Ник: 2–20 букв, цифр, _ или -. Пароль: 8–128 символов.');
  if(['шенрон','shenron','иишенрон','система','system','admin','админ'].includes(nickKey(nick)))fail(400,'Этот ник зарезервирован.');
  if(authInFlight>=4)fail(429,'Сервер занят, повтори позже.');authInFlight++;
  let u;try{u=db.prepare('SELECT * FROM users WHERE nick_key=?').get(nickKey(nick));if(p==='/api/register'){if(u)fail(409,'Ник уже занят.');const hash=await hashPassword(password);try{const r=db.prepare('INSERT INTO users(nick,nick_key,password) VALUES(?,?,?)').run(nick,nickKey(nick),hash);u=db.prepare('SELECT * FROM users WHERE id=?').get(r.lastInsertRowid);}catch(e){if(String(e.message).includes('UNIQUE'))fail(409,'Ник уже занят.');throw e;}}else{if(!u||!(await checkPassword(password,u.password)))fail(401,'Неверный ник или пароль.');if(u.banned)fail(403,'Доступ ограничен модератором.');}}finally{authInFlight--;}
  const previous=session(req);if(previous){db.prepare('DELETE FROM sessions WHERE token=?').run(previous.token);closeSessions(c=>c.token===previous.token);}
  const token=randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(token),u.id,Date.now()+TTL);res.setHeader('Set-Cookie',cookie(token,TTL/1000));return json(res,200,userView(u));
 }
 const u=session(req);if(!u)fail(401,'Войди в аккаунт.');
 if(method==='GET'&&p==='/api/me')return json(res,200,userView(u));
 if(method==='POST'&&p==='/api/logout'){db.prepare('DELETE FROM sessions WHERE token=?').run(u.token);closeSessions(c=>c.token===u.token);res.setHeader('Set-Cookie',cookie('',0));return json(res,200,{ok:true});}
 if(method==='GET'&&p==='/api/history'){const before=Number(url.searchParams.get('before')||Number.MAX_SAFE_INTEGER);if(!Number.isSafeInteger(before)||before<1)fail(400,'Неверный курсор.');return json(res,200,db.prepare('SELECT * FROM messages WHERE id<? ORDER BY id DESC LIMIT 50').all(before).reverse());}
 if(method==='GET'&&p==='/api/events'){
  if(req.headers['sec-fetch-site']==='cross-site'||(req.headers.origin&&!sameOrigin(req)))fail(403,'Недопустимый источник подключения.');
  if(clients.size>=MAX_CLIENTS||[...clients].filter(c=>c.id===u.id).length>=4)fail(429,'Слишком много подключений.');
  res.writeHead(200,{'Content-Type':'text/event-stream; charset=utf-8','Cache-Control':'no-cache, no-transform','Connection':'keep-alive','X-Accel-Buffering':'no'});res.write('retry: 3000\n\n');const c={res,id:u.id,token:u.token,expires:u.expires};clients.add(c);res.on('close',()=>{clients.delete(c);publishOnline();});sendEvent(c,'ready',{});publishOnline();return;
 }
 if(method==='POST'&&p==='/api/messages'){rate('msg:'+u.id,8,10000);const b=await body(req);let text=typeof b.text==='string'?b.text.trim():'';if(!text||text.length>1000)fail(400,'Сообщение: от 1 до 1000 символов.');text=text.replace(bad,'***');const msg=addMessage(u.id,u.nick,text);const cmd=text.toLowerCase();if(cmd==='!tiktok')addMessage(null,'Шенрон','Свежие Dragon Ball эдиты ждут тебя: нажми «TikTok NAVOI» в меню.',1);if(cmd==='!сила')addMessage(null,'Шенрон',`${u.nick}, твоя боевая мощь: ${5000+Math.floor(Math.random()*95000)} единиц!`,1);if(cmd==='!help'||cmd==='!помощь')addMessage(null,'Шенрон','Команды: !tiktok — канал NAVOI, !сила — случайная боевая мощь, !помощь — список команд.',1);return json(res,201,msg);}
 if(method==='POST'&&p==='/api/profile'){rate('profile:'+u.id,10,60000);const b=await body(req);const bio=typeof b.bio==='string'?b.bio.trim():'',tiktok=typeof b.tiktok==='string'?b.tiktok.trim().replace(/^@/,''):'';if(bio.length>140||(tiktok&&!/^[A-Za-z0-9_.]{1,24}$/.test(tiktok)))fail(400,'Проверь описание и ник TikTok.');db.prepare('UPDATE users SET bio=?,tiktok=? WHERE id=?').run(bio,tiktok,u.id);publishOnline();return json(res,200,userView(db.prepare('SELECT * FROM users WHERE id=?').get(u.id)));}
 if(p.startsWith('/api/admin/')){if(!u.admin)fail(403,'Только для модератора.');if(method==='GET'&&p==='/api/admin/users')return json(res,200,db.prepare('SELECT id,nick,admin,banned FROM users ORDER BY id DESC LIMIT 500').all());if(method==='POST'){rate('admin:'+u.id,30,60000);const b=await body(req),id=b.id;if(!Number.isSafeInteger(id)||id<1)fail(400,'Неверный ID.');if(p==='/api/admin/delete'){db.prepare('DELETE FROM messages WHERE id=?').run(id);broadcast('deleted',{id});return json(res,200,{ok:true});}if(p==='/api/admin/ban'){const target=db.prepare('SELECT * FROM users WHERE id=?').get(id);if(!target||target.admin)fail(400,'Нельзя изменить доступ администратора.');const banned=b.banned===true?1:0;db.prepare('UPDATE users SET banned=? WHERE id=?').run(banned,id);if(banned){db.prepare('DELETE FROM sessions WHERE user_id=?').run(id);closeSessions(c=>c.id===id);}return json(res,200,{ok:true});}}}
 return json(res,404,{error:'Не найдено.'});
 }catch(e){if(!e.status)console.error('Request error:',e.message);if(!res.headersSent)json(res,e.status||500,{error:e.status?e.message:'Ошибка сервера.'});else res.end();}});
const timer=setInterval(()=>{const now=Date.now();for(const [k,v] of limits)if(v.until<=now)limits.delete(k);db.prepare('DELETE FROM sessions WHERE expires<=?').run(now);for(const c of clients){if(c.expires<=now){clients.delete(c);c.res.end();publishOnline();}else sendEvent(c,'heartbeat',{});}},15000);timer.unref();
server.requestTimeout=15000;server.headersTimeout=10000;server.listen(PORT,HOST,()=>console.log(`NAVOI Chat: http://${HOST}:${server.address().port}`));
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>{clearInterval(timer);for(const c of clients)c.res.end();server.close(()=>{db.close();process.exit(0);});});
