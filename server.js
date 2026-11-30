'use strict';
// سيرفر منيو المطعم - بدون أي مكتبات خارجية (يحتاج Node.js 16 أو أحدث)
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const UP = path.join(DATA, 'uploads');
const MENU_F = path.join(DATA, 'menu.json');
const AUTH_F = path.join(DATA, 'auth.json');
fs.mkdirSync(UP, { recursive: true });

const readJSON = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJSON = (f, o) => { const t = f + '.tmp'; fs.writeFileSync(t, JSON.stringify(o)); fs.renameSync(t, f); };
const rid = () => 'x' + crypto.randomBytes(5).toString('hex');

const defaultMenu = {
  name: 'مطعمنا', tag: 'أهلاً بكم، تفضلوا بتصفح قائمة الطعام',
  header: { mode: 'gradient', c1: '#7b241c', c2: '#c0392b', image: '', overlay: 45, logo: '' },
  groups: [
    { id: 'g1', name: 'المقبلات', items: [
      { id: 'i1', name: 'حمص بالطحينة', desc: 'حمص كريمي مع زيت الزيتون والبابريكا', price: '12', img: '' },
      { id: 'i2', name: 'متبل', desc: 'باذنجان مشوي مع الطحينة والثوم', price: '14', img: '' } ] },
    { id: 'g2', name: 'الأطباق الرئيسية', items: [
      { id: 'i3', name: 'مشاوي مشكلة', desc: 'تشكيلة من اللحم والدجاج مع الأرز والسلطة', price: '55', img: '' } ] },
    { id: 'g3', name: 'المشروبات', items: [] }
  ]
};

/* ---------- المصادقة ---------- */
const hasAuth = () => fs.existsSync(AUTH_F);
let setupCode = hasAuth() ? null : crypto.randomBytes(4).toString('hex');
const sessions = new Map();          // token -> انتهاء الصلاحية
const fails = new Map();             // ip -> {n, t}
const SESSION_MS = 12 * 3600 * 1000;

const scrypt = (pw, salt) => crypto.scryptSync(pw, salt, 64);
function setPassword(pw) {
  const salt = crypto.randomBytes(16);
  writeJSON(AUTH_F, { salt: salt.toString('hex'), hash: scrypt(pw, salt).toString('hex') });
}
function checkPassword(pw) {
  const a = readJSON(AUTH_F, null); if (!a) return false;
  return crypto.timingSafeEqual(scrypt(pw, Buffer.from(a.salt, 'hex')), Buffer.from(a.hash, 'hex'));
}
function cookies(req) {
  const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); });
  return o;
}
function isAuthed(req) {
  const t = cookies(req).sid; const e = t && sessions.get(t);
  if (!e) return false; if (e < Date.now()) { sessions.delete(t); return false; } return true;
}
function newSession(req, res) {
  const t = crypto.randomBytes(32).toString('hex'); sessions.set(t, Date.now() + SESSION_MS);
  const secure = (req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}${secure}`);
}
const ipOf = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?').split(',')[0].trim();
function blocked(ip) { const f = fails.get(ip); return f && f.n >= 5 && Date.now() - f.t < 10 * 60000; }
function fail(ip) { const f = fails.get(ip); if (!f || Date.now() - f.t > 10 * 60000) fails.set(ip, { n: 1, t: Date.now() }); else { f.n++; f.t = Date.now(); } }

/* ---------- تنظيف البيانات ---------- */
const S = (v, m) => typeof v === 'string' ? v.slice(0, m) : '';
const ID = v => S(v, 30).replace(/[^\w-]/g, '') || rid();
const IMG = v => typeof v === 'string' && /^\/uploads\/[\w-]+\.jpg$/.test(v) ? v : '';
const COL = v => typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v) ? v : '#c0392b';
function clean(m) {
  const h = m.header || {};
  return {
    name: S(m.name, 80), tag: S(m.tag, 160),
    header: { mode: h.mode === 'image' ? 'image' : 'gradient', c1: COL(h.c1), c2: COL(h.c2), image: IMG(h.image),
      overlay: Math.max(0, Math.min(90, +h.overlay || 0)), logo: IMG(h.logo) },
    groups: (Array.isArray(m.groups) ? m.groups : []).slice(0, 60).map(g => ({
      id: ID(g.id), name: S(g.name, 80),
      items: (Array.isArray(g.items) ? g.items : []).slice(0, 300).map(i => ({
        id: ID(i.id), name: S(i.name, 100), desc: S(i.desc, 600),
        price: S(i.price, 20).replace(/[^\d.,٠-٩]/g, ''), img: IMG(i.img) }))
    }))
  };
}
function cleanupImages(menu) {
  const used = new Set(); const add = u => u && used.add(path.basename(u));
  add(menu.header.image); add(menu.header.logo);
  menu.groups.forEach(g => g.items.forEach(i => add(i.img)));
  for (const f of fs.readdirSync(UP)) {
    const p = path.join(UP, f);
    try { if (!used.has(f) && Date.now() - fs.statSync(p).mtimeMs > 3600e3) fs.unlinkSync(p); } catch {}
  }
}

/* ---------- أدوات HTTP ---------- */
function readBody(req, limit) {
  return new Promise((ok, no) => {
    let n = 0; const c = [];
    req.on('data', d => { n += d.length; if (n > limit) { no(Object.assign(new Error('الحجم كبير جداً'), { code: 413 })); req.destroy(); } else c.push(d); });
    req.on('end', () => ok(Buffer.concat(c)));
    req.on('error', no);
  });
}
async function readJSONBody(req, limit = 1e6) {
  const b = await readBody(req, limit);
  try { return JSON.parse(b.toString() || '{}'); } catch { throw Object.assign(new Error('طلب غير صالح'), { code: 400 }); }
}
function send(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(b);
}
const HEAD = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'"
};

/* ---------- الخادم ---------- */
http.createServer(async (req, res) => {
  for (const k in HEAD) res.setHeader(k, HEAD[k]);
  const url = req.url.split('?')[0], ip = ipOf(req);
  try {
    // ملفات ثابتة
    if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    if (req.method === 'GET' && url.startsWith('/uploads/')) {
      const f = url.slice(9);
      if (!/^[\w-]+\.jpg$/.test(f) || !fs.existsSync(path.join(UP, f))) { res.writeHead(404); return res.end(); }
      res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable' });
      return fs.createReadStream(path.join(UP, f)).pipe(res);
    }

    // واجهات عامة
    if (req.method === 'GET' && url === '/api/menu')
      return send(res, 200, { menu: readJSON(MENU_F, defaultMenu), authed: isAuthed(req), setup: !hasAuth() });

    if (req.method === 'POST' && url === '/api/setup') {
      if (hasAuth()) return send(res, 403, { error: 'تم إعداد الحساب مسبقاً' });
      if (blocked(ip)) return send(res, 429, { error: 'محاولات كثيرة، انتظر قليلاً' });
      const b = await readJSONBody(req, 1e4);
      if (!setupCode || String(b.code || '').trim() !== setupCode) { fail(ip); return send(res, 403, { error: 'رمز الإعداد غير صحيح (يظهر في نافذة تشغيل السيرفر)' }); }
      if (typeof b.password !== 'string' || b.password.length < 6) return send(res, 400, { error: 'كلمة المرور 6 أحرف على الأقل' });
      setPassword(b.password); setupCode = null; newSession(req, res);
      return send(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url === '/api/login') {
      if (blocked(ip)) return send(res, 429, { error: 'محاولات كثيرة، انتظر 10 دقائق' });
      const b = await readJSONBody(req, 1e4);
      if (typeof b.password !== 'string' || !checkPassword(b.password)) { fail(ip); return send(res, 401, { error: 'كلمة المرور غير صحيحة' }); }
      fails.delete(ip); newSession(req, res); return send(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url === '/api/logout') {
      sessions.delete(cookies(req).sid);
      res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
      return send(res, 200, { ok: true });
    }

    // واجهات تتطلب تسجيل دخول صاحب المطعم
    if (url.startsWith('/api/')) {
      if (!isAuthed(req)) return send(res, 401, { error: 'يلزم تسجيل دخول صاحب المطعم' });

      if (req.method === 'PUT' && url === '/api/menu') {
        const m = clean(await readJSONBody(req, 1e6));
        writeJSON(MENU_F, m); cleanupImages(m); return send(res, 200, { ok: true, menu: m });
      }
      if (req.method === 'POST' && url === '/api/upload') {
        const b = await readJSONBody(req, 6e6);
        const pre = 'data:image/jpeg;base64,';
        if (typeof b.dataUrl !== 'string' || !b.dataUrl.startsWith(pre)) return send(res, 400, { error: 'صيغة الصورة غير مدعومة' });
        const buf = Buffer.from(b.dataUrl.slice(pre.length), 'base64');
        if (buf.length < 100 || buf.length > 4e6 || buf[0] !== 0xFF || buf[1] !== 0xD8) return send(res, 400, { error: 'صورة غير صالحة' });
        const name = crypto.randomBytes(12).toString('hex') + '.jpg';
        fs.writeFileSync(path.join(UP, name), buf);
        return send(res, 200, { url: '/uploads/' + name });
      }
      if (req.method === 'POST' && url === '/api/password') {
        if (blocked(ip)) return send(res, 429, { error: 'محاولات كثيرة، انتظر قليلاً' });
        const b = await readJSONBody(req, 1e4);
        if (typeof b.current !== 'string' || !checkPassword(b.current)) { fail(ip); return send(res, 403, { error: 'كلمة المرور الحالية غير صحيحة' }); }
        if (typeof b.next !== 'string' || b.next.length < 6) return send(res, 400, { error: 'كلمة المرور الجديدة 6 أحرف على الأقل' });
        setPassword(b.next); return send(res, 200, { ok: true });
      }
    }
    send(res, 404, { error: 'غير موجود' });
  } catch (e) {
    send(res, e.code === 413 || e.code === 400 ? e.code : 500, { error: e.code ? e.message : 'خطأ في الخادم' });
  }
}).listen(PORT, '0.0.0.0', () => {
  console.log(`\nالمنيو يعمل على: http://localhost:${PORT}`);
  if (setupCode) console.log(`\n>>> أول مرة: افتح الصفحة واضغط 🔒 ثم أدخل رمز الإعداد التالي: ${setupCode}\n`);
});
