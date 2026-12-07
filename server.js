const express = require('express'), crypto = require('crypto'), fs = require('fs'), path = require('path'), tmi = require('tmi.js');
const { TWITCH_CLIENT_ID: CID, TWITCH_CLIENT_SECRET: CSEC, BASE_URL, SECRET_KEY, DATA_DIR = './data', PORT = 3000 } = process.env;
if (!CID || !CSEC || !BASE_URL || !SECRET_KEY || SECRET_KEY.length < 32) { console.error('Missing env vars (SECRET_KEY must be 32+ chars)'); process.exit(1); }
const KEY = crypto.createHash('sha256').update(SECRET_KEY).digest();
const REDIRECT = BASE_URL.replace(/\/$/, '') + '/auth/callback';
const secure = BASE_URL.startsWith('https');

// ---------- storage (tokens are encrypted with AES-256-GCM) ----------
fs.mkdirSync(DATA_DIR, { recursive: true });
const FILE = path.join(DATA_DIR, 'db.json');
let db = { users: {} }; try { db = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch {}
const save = () => { fs.writeFileSync(FILE + '.tmp', JSON.stringify(db)); fs.renameSync(FILE + '.tmp', FILE); };
const enc = t => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv); const d = Buffer.concat([c.update(t, 'utf8'), c.final()]); return Buffer.concat([iv, c.getAuthTag(), d]).toString('base64'); };
const dec = s => { const b = Buffer.from(s, 'base64'), d = crypto.createDecipheriv('aes-256-gcm', KEY, b.subarray(0, 12)); d.setAuthTag(b.subarray(12, 28)); return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'); };

// ---------- signed cookies ----------
const sign = v => v + '.' + crypto.createHmac('sha256', KEY).update(v).digest('hex');
const unsign = s => { if (!s) return; const i = s.lastIndexOf('.'); if (i < 0) return; const v = s.slice(0, i), e = sign(v); return s.length === e.length && crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e)) ? v : undefined; };
const cookies = q => Object.fromEntries((q.headers.cookie || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(a => a[0]));
const setCookie = (s, n, v, age) => s.append('Set-Cookie', `${n}=${v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${age}${secure ? '; Secure' : ''}`);

// ---------- Twitch tokens ----------
async function tokenReq(p) {
  const r = await fetch('https://id.twitch.tv/oauth2/token', { method: 'POST', body: new URLSearchParams({ client_id: CID, client_secret: CSEC, ...p }) });
  if (!r.ok) throw new Error('token');
  return r.json();
}
const store = (u, t) => { u.at = enc(t.access_token); u.rt = enc(t.refresh_token); u.exp = Date.now() + t.expires_in * 1000; save(); };
async function getToken(u) {
  if (u.exp - Date.now() < 300000) store(u, await tokenReq({ grant_type: 'refresh_token', refresh_token: dec(u.rt) }));
  return dec(u.at);
}

// ---------- bot engine ----------
const bots = new Map();
function match(commands, msg) {
  const text = msg.trim().toLowerCase();
  return [...commands].sort((a, b) => b.trigger.length - a.trigger.length).find(c => {
    const t = c.trigger.toLowerCase();
    return text.startsWith(t) && (text.length === t.length || /\s/.test(text[t.length]));
  });
}
function syncTimers(u) {
  const b = bots.get(u.id); if (!b) return;
  b.iv.forEach(clearInterval);
  b.iv = u.timers.filter(t => t.enabled).map(t => setInterval(() => b.c.say(u.login, t.message).catch(() => {}), t.minutes * 60000));
}
async function startBot(u) {
  if (bots.has(u.id)) return;
  const c = new tmi.Client({ identity: { username: u.login, password: async () => 'oauth:' + await getToken(u) }, channels: [u.login] });
  const last = {};
  c.on('message', (ch, tags, msg, self) => {
    if (self) return;
    const m = match(u.commands, msg);
    if (!m || Date.now() - (last[m.id] || 0) < 3000) return;
    last[m.id] = Date.now();
    c.say(ch, m.reply).catch(() => {});
  });
  await c.connect();
  bots.set(u.id, { c, iv: [] });
  u.running = true; save(); syncTimers(u);
}
function stopBot(u) {
  const b = bots.get(u.id);
  if (b) { b.iv.forEach(clearInterval); b.c.disconnect().catch(() => {}); bots.delete(u.id); }
  u.running = false; save();
}

// ---------- web ----------
const app = express(); app.disable('x-powered-by');
app.use((q, s, n) => { s.set({ 'Content-Security-Policy': "default-src 'self'; img-src 'self' https://static-cdn.jtvnw.net; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' }); n(); });
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/auth/login', (q, s) => {
  const st = crypto.randomBytes(16).toString('hex'); setCookie(s, 'st', sign(st), 600);
  s.redirect('https://id.twitch.tv/oauth2/authorize?' + new URLSearchParams({ client_id: CID, redirect_uri: REDIRECT, response_type: 'code', scope: 'chat:read chat:edit', state: st, force_verify: 'true' }));
});
app.get('/auth/callback', async (q, s) => {
  try {
    const st = unsign(cookies(q).st);
    if (!q.query.code || !st || q.query.state !== st) throw 0;
    const t = await tokenReq({ code: q.query.code, grant_type: 'authorization_code', redirect_uri: REDIRECT });
    const r = await fetch('https://api.twitch.tv/helix/users', { headers: { Authorization: 'Bearer ' + t.access_token, 'Client-Id': CID } });
    const me = (await r.json()).data[0];
    const u = db.users[me.id] || (db.users[me.id] = { commands: [], timers: [], running: false });
    Object.assign(u, { id: me.id, login: me.login, name: me.display_name, avatar: me.profile_image_url });
    store(u, t);
    setCookie(s, 'sid', sign(me.id), 2592000); s.redirect('/');
  } catch { s.status(400).send('فشل تسجيل الدخول، حاول مرة ثانية'); }
});

const api = express.Router();
api.use((q, s, n) => { const id = unsign(cookies(q).sid), u = id && db.users[id]; if (!u) return s.status(401).json({ error: 'unauth' }); q.u = u; n(); });
app.use('/api', api);

const pub = u => ({ login: u.login, name: u.name, avatar: u.avatar, running: u.running, commands: u.commands, timers: u.timers });
const str = (v, n) => typeof v === 'string' && v.trim().length > 0 && v.trim().length <= n ? v.trim() : null;
const bad = (s, m = 'بيانات غير صحيحة') => s.status(400).json({ error: m });

api.get('/me', (q, s) => s.json(pub(q.u)));
api.post('/bot', async (q, s) => {
  try { q.body.run ? await startBot(q.u) : stopBot(q.u); s.json(pub(q.u)); }
  catch { s.status(500).json({ error: 'تعذر تشغيل البوت، سجّل الدخول من جديد' }); }
});
api.post('/commands', (q, s) => {
  const t = str(q.body.trigger, 50), r = str(q.body.reply, 450), u = q.u;
  if (!t || !r) return bad(s);
  if (u.commands.length >= 100 || u.commands.some(c => c.trigger.toLowerCase() === t.toLowerCase())) return bad(s, 'الأمر موجود مسبقًا أو وصلت للحد الأعلى');
  u.commands.push({ id: crypto.randomUUID(), trigger: t, reply: r }); save(); s.json(pub(u));
});
api.delete('/commands/:id', (q, s) => { q.u.commands = q.u.commands.filter(c => c.id !== q.params.id); save(); s.json(pub(q.u)); });
api.post('/timers', (q, s) => {
  const m = str(q.body.message, 450), n = Number(q.body.minutes), u = q.u;
  if (!m || !Number.isInteger(n) || n < 1 || n > 1440) return bad(s);
  if (u.timers.length >= 20) return bad(s, 'وصلت للحد الأعلى');
  u.timers.push({ id: crypto.randomUUID(), message: m, minutes: n, enabled: true }); save(); syncTimers(u); s.json(pub(u));
});
api.patch('/timers/:id', (q, s) => {
  const t = q.u.timers.find(x => x.id === q.params.id); if (!t) return bad(s);
  t.enabled = !!q.body.enabled; save(); syncTimers(q.u); s.json(pub(q.u));
});
api.delete('/timers/:id', (q, s) => { q.u.timers = q.u.timers.filter(t => t.id !== q.params.id); save(); syncTimers(q.u); s.json(pub(q.u)); });
api.post('/logout', (q, s) => { setCookie(s, 'sid', '', 0); s.json({}); });
api.post('/delete', async (q, s) => {
  const u = q.u; stopBot(u);
  try { await fetch('https://id.twitch.tv/oauth2/revoke', { method: 'POST', body: new URLSearchParams({ client_id: CID, token: dec(u.at) }) }); } catch {}
  delete db.users[u.id]; save(); setCookie(s, 'sid', '', 0); s.json({});
});

Object.values(db.users).filter(u => u.running).forEach(u => startBot(u).catch(() => { u.running = false; save(); }));
app.listen(PORT, '0.0.0.0', () => console.log('Running on ' + PORT));
