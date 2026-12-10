const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '4kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const dbUrl = process.env.DATABASE_URL;
if (!dbUrl) {
  console.error('DATABASE_URL is not set');
  process.exit(1);
}

const host = new URL(dbUrl).hostname;
const local = host === 'localhost' || host === '127.0.0.1';
const pool = new Pool({
  connectionString: dbUrl,
  ssl: host.includes('.') && !local ? { rejectUnauthorized: false } : false,
});

const WIPE_CODE = 'WIPE2013';

let total = 0;
let since = null;
let board = [];
let boardDirty = false;
let announcement = null;
let maintenanceMode = false;
let ipBans = {}; // ip -> { reason, bannedAt, by }
let chaos = {
  type: null, // 'multiplier' | 'flash_sale' | 'click_rain' | 'ui_chaos' | null
  multiplier: 1,
  discountPct: 0,
  expiresAt: 0,
};
let auditLogs = [];
let auditDirty = false;

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function getActiveChaos() {
  if (chaos.type && chaos.expiresAt && Date.now() >= chaos.expiresAt) {
    chaos = { type: null, multiplier: 1, discountPct: 0, expiresAt: 0 };
  }
  return chaos;
}

function getEffectivePrice(basePrice) {
  const c = getActiveChaos();
  if (c.type === 'flash_sale' && c.discountPct > 0) {
    return Math.max(1, Math.round(basePrice * (1 - c.discountPct / 100)));
  }
  return basePrice;
}

function getShopWithPrices() {
  const out = {};
  for (const [k, v] of Object.entries(SHOP)) {
    out[k] = getEffectivePrice(v);
  }
  return out;
}

async function recordAudit(actor, action, target, details) {
  try {
    await pool.query(
      'INSERT INTO audit_logs (actor, action, target, details) VALUES ($1, $2, $3, $4)',
      [actor || 'System', action, target || null, details || null]
    );
    await loadAuditLogs();
    auditDirty = true;
    scheduleBroadcast();
  } catch (e) {
    console.error('audit log error:', e);
  }
}

async function loadAuditLogs() {
  const r = await pool.query(
    'SELECT id, actor, action, target, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 40'
  );
  auditLogs = r.rows.map((row) => ({
    id: Number(row.id),
    actor: row.actor,
    action: row.action,
    target: row.target || null,
    details: row.details || null,
    createdAt: row.created_at.toISOString(),
  }));
}

const clients = new Set();

function payload() {
  return `data: ${JSON.stringify({
    total,
    online: clients.size,
    since,
    board,
    announcement,
    maintenanceMode,
    chaos: getActiveChaos(),
    shop: getShopWithPrices(),
    auditLogs,
  })}\n\n`;
}

async function loadBoard() {
  const r = await pool.query(
    'SELECT username, clicks, name_style, tag FROM users WHERE clicks > 0 AND banned = false ORDER BY clicks DESC, id ASC LIMIT 5'
  );
  board = r.rows.map((x) => ({
    username: x.username,
    clicks: Number(x.clicks),
    style: x.name_style || null,
    tag: x.tag || null,
  }));
}

let broadcastTimer = null;
function scheduleBroadcast() {
  if (broadcastTimer) return;
  broadcastTimer = setTimeout(async () => {
    broadcastTimer = null;
    if (boardDirty) {
      boardDirty = false;
      try {
        await loadBoard();
      } catch (e) {
        console.error(e);
      }
    }
    if (auditDirty) {
      auditDirty = false;
      try {
        await loadAuditLogs();
      } catch (e) {
        console.error(e);
      }
    }
    const msg = payload();
    for (const res of clients) res.write(msg);
  }, 400);
}

// ---------- rate limits & click speed detector ----------
const clickEvents = new Map();
const CPS_WINDOW_MS = 1000;
const CPS_THRESHOLD = 18;

function recordClicksAndCheckSpeed(userId, count) {
  const now = Date.now();
  const arr = (clickEvents.get(userId) || []).filter((e) => now - e.ts <= CPS_WINDOW_MS);
  arr.push({ ts: now, count });
  clickEvents.set(userId, arr);
  const clicksInLastSec = arr.reduce((sum, e) => sum + e.count, 0);
  return { suspicious: clicksInLastSec > CPS_THRESHOLD, clicksInLastSec };
}

function generateHoldId() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = 'HLD-';
  for (let i = 0; i < 8; i++) {
    code += chars[crypto.randomInt(0, chars.length)];
  }
  return code;
}

const windows = new Map();
function hit(key, limit, windowMs) {
  const now = Date.now();
  const w = windows.get(key);
  if (!w || now > w.reset) {
    windows.set(key, { count: 1, reset: now + windowMs });
    return true;
  }
  if (w.count >= limit) return false;
  w.count++;
  return true;
}

setInterval(() => {
  const now = Date.now();
  for (const [k, arr] of clickEvents) {
    const kept = arr.filter((e) => now - e.ts <= CPS_WINDOW_MS);
    if (kept.length) clickEvents.set(k, kept);
    else clickEvents.delete(k);
  }
  for (const [k, w] of windows) if (w.reset < now) windows.delete(k);
  getActiveChaos();
}, 30000);

// ---------- passwords, IPs & sessions ----------
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt, 64);
  return salt.toString('hex') + ':' + key.toString('hex');
}
async function checkPassword(pw, stored) {
  const [saltHex, keyHex] = stored.split(':');
  const key = await scrypt(pw, Buffer.from(saltHex, 'hex'), 64);
  const expected = Buffer.from(keyHex, 'hex');
  return key.length === expected.length && crypto.timingSafeEqual(key, expected);
}

async function trackUserIp(userId, ip) {
  if (!ip || ip === 'unknown') return;
  try {
    await pool.query(
      `UPDATE users
       SET last_ip = $2,
           ips = (
             SELECT ARRAY(
               SELECT elem FROM unnest(array_append(COALESCE(ips, ARRAY[]::text[]), $2::text)) WITH ORDINALITY AS t(elem, ord)
               WHERE elem IS NOT NULL AND elem <> ''
               GROUP BY elem
               ORDER BY MAX(ord) DESC
               LIMIT 10
             )
           )
       WHERE id = $1`,
      [userId, ip]
    );
  } catch (e) {
    console.error('trackUserIp error:', e);
  }
}

const SESSION_SECONDS = 30 * 24 * 3600;
const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');
const sessionCache = new Map();

function getCookie(req, name) {
  const h = req.headers.cookie || '';
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
function setSessionCookie(req, res, token) {
  const secure = req.secure ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_SECONDS}${secure}`);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}
async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await pool.query('INSERT INTO sessions (token_hash, user_id) VALUES ($1, $2)', [sha(token), userId]);
  return token;
}
async function userFromReq(req) {
  const token = getCookie(req, 'sid');
  if (!token) return null;
  const h = sha(token);
  const c = sessionCache.get(h);
  if (c && c.until > Date.now()) return c.user;
  const r = await pool.query(
    `SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.created_at > now() - interval '30 days'`,
    [h]
  );
  if (!r.rows[0]) {
    sessionCache.delete(h);
    return null;
  }
  const user = { id: r.rows[0].id, username: r.rows[0].username };
  sessionCache.set(h, { user, until: Date.now() + 60000 });
  return user;
}

const ADMIN_USER = (process.env.ADMIN_USER || 'Thedevnamedkon').trim().toLowerCase();
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';

async function getUserStatus(userId) {
  const r = await pool.query(
    'SELECT username_lower, banned, on_hold, hold_until, hold_reason, hold_id, is_admin FROM users WHERE id = $1',
    [userId]
  );
  const row = r.rows[0];
  if (!row) return { banned: false, on_hold: false, hold_until: null, hold_reason: null, hold_id: null, is_admin: false };
  let onHold = Boolean(row.on_hold);
  let holdUntil = row.hold_until ? new Date(row.hold_until).toISOString() : null;
  if (onHold && row.hold_until && Date.now() >= new Date(row.hold_until).getTime()) {
    onHold = false;
    holdUntil = null;
    await pool.query('UPDATE users SET on_hold = false, hold_until = NULL WHERE id = $1', [userId]);
  }
  const admin = Boolean(row.is_admin) || (ADMIN_USER && row.username_lower === ADMIN_USER);
  return {
    banned: Boolean(row.banned),
    on_hold: onHold,
    hold_until: holdUntil,
    hold_reason: row.hold_reason,
    hold_id: row.hold_id,
    is_admin: admin,
  };
}

async function canAdmin(req) {
  const key = req.headers['x-admin-key'] || (req.body && req.body.secret);
  if (ADMIN_SECRET && key === ADMIN_SECRET) return true;
  const u = await userFromReq(req);
  if (!u) return false;
  const st = await getUserStatus(u.id);
  return !st.banned && st.is_admin;
}

// Block banned IPs globally (except /healthz)
app.use(async (req, res, next) => {
  if (req.path === '/healthz') return next();
  const ip = getClientIp(req);
  const ban = ipBans[ip];
  if (ban) {
    if (req.path.startsWith('/api/')) {
      return res.status(403).json({
        error: 'ip_banned',
        ip,
        reason: ban.reason || 'Your IP address is banned.',
      });
    }
    return res.status(403).send(`Access denied: IP ${ip} is banned (${ban.reason || 'Rule violation'}).`);
  }
  next();
});

const NAME_RE = /^[A-Za-z0-9_]{3,16}$/;

const SHOP = {
  neon: 5000,
  rush: 5000,
  sfx_arcade: 1250,
  sfx_bubble: 1250,
  sfx_laser: 1250,
  sfx_bass: 1250,
  skin_ocean: 1500,
  skin_forest: 1500,
  skin_violet: 2500,
  skin_gold: 4000,
  skin_rainbow: 8000,
  name_blue: 1000,
  name_green: 1000,
  name_pink: 2000,
  name_gold: 4000,
  name_rainbow: 8000,
  tag_grinder: 1500,
  tag_rich: 1500,
  tag_pro: 1500,
  tag_chill: 1500,
  tag_turbo: 1500,
  tag_lucky: 1500,
  bg_sunset: 2000,
  bg_midnight: 2500,
  bg_mint: 2000,
  bg_aurora: 4500,
};

const SOUNDS = ['sfx_arcade', 'sfx_bubble', 'sfx_laser', 'sfx_bass'];
const SKINS = ['skin_ocean', 'skin_forest', 'skin_violet', 'skin_gold', 'skin_rainbow'];
const NAME_STYLES = ['name_blue', 'name_green', 'name_pink', 'name_gold', 'name_rainbow'];
const TAGS = ['tag_grinder', 'tag_rich', 'tag_pro', 'tag_chill', 'tag_turbo', 'tag_lucky'];
const BACKGROUNDS = ['bg_sunset', 'bg_midnight', 'bg_mint', 'bg_aurora'];

function cred(req) {
  const b = req.body || {};
  return {
    username: typeof b.username === 'string' ? b.username.trim() : '',
    password: typeof b.password === 'string' ? b.password : '',
  };
}

// ---------- routes ----------
app.get('/healthz', (req, res) => res.send('ok'));

app.get('/api/stream', (req, res) => {
  res.set({
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  res.flushHeaders();
  clients.add(res);
  res.write(payload());
  scheduleBroadcast();
  req.on('close', () => {
    clients.delete(res);
    scheduleBroadcast();
  });
});

setInterval(() => {
  for (const res of clients) res.write(': ping\n\n');
}, 25000);

app.post('/api/signup', async (req, res) => {
  const { username, password } = cred(req);
  const ip = getClientIp(req);
  if (!NAME_RE.test(username)) {
    return res.status(400).json({ error: 'Name must be 3–16 letters, numbers or underscores.' });
  }
  if (password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: 'Password must be 8–100 characters.' });
  }
  try {
    const hash = await hashPassword(password);
    const r = await pool.query(
      'INSERT INTO users (username, username_lower, pass_hash, last_ip, ips) VALUES ($1, $2, $3, $4, ARRAY[$4::text]) RETURNING id, username, clicks, money',
      [username, username.toLowerCase(), hash, ip]
    );
    const u = r.rows[0];
    setSessionCookie(req, res, await createSession(u.id));
    res.json({ username: u.username, clicks: Number(u.clicks), money: Number(u.money) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'That name is taken.' });
    console.error(e);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

app.post('/api/login', async (req, res) => {
  const ip = getClientIp(req);
  if (!hit('login:' + ip, 20, 600000)) {
    return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  }
  const { username, password } = cred(req);
  if (!username || !password || password.length > 100) {
    return res.status(401).json({ error: 'Wrong name or password.' });
  }
  try {
    const r = await pool.query(
      'SELECT id, username, pass_hash, clicks, money, banned FROM users WHERE username_lower = $1',
      [username.toLowerCase()]
    );
    const u = r.rows[0];
    let ok = false;
    if (u) ok = await checkPassword(password, u.pass_hash);
    else await scrypt(password, 'dummy-salt-16byt', 64);
    if (!ok) return res.status(401).json({ error: 'Wrong name or password.' });
    if (u.banned) return res.status(403).json({ error: 'This account is banned.' });
    await trackUserIp(u.id, ip);
    setSessionCookie(req, res, await createSession(u.id));
    res.json({ username: u.username, clicks: Number(u.clicks), money: Number(u.money) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

app.post('/api/logout', async (req, res) => {
  const token = getCookie(req, 'sid');
  if (token) {
    const h = sha(token);
    sessionCache.delete(h);
    try {
      await pool.query('DELETE FROM sessions WHERE token_hash = $1', [h]);
    } catch (e) {
      console.error(e);
    }
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.post('/api/account/rename', async (req, res) => {
  let user;
  try {
    user = await userFromReq(req);
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'db' });
  }
  if (!user) return res.status(401).json({ error: 'Log in first.' });
  const st = await getUserStatus(user.id);
  if (st.banned) return res.status(403).json({ error: 'Your account is banned.' });
  if (st.on_hold) return res.status(403).json({ error: 'Your account is on hold.' });
  if (!hit('rename:' + user.id, 5, 3600000)) {
    return res.status(429).json({ error: 'You can only change your name a few times per hour.' });
  }

  const newName = req.body && typeof req.body.username === 'string' ? req.body.username.trim() : '';
  if (!NAME_RE.test(newName)) {
    return res.status(400).json({ error: 'Name must be 3–16 letters, numbers or underscores.' });
  }
  if (newName.toLowerCase() === user.username.toLowerCase() && newName === user.username) {
    return res.status(400).json({ error: 'That is already your current name.' });
  }

  try {
    const r = await pool.query(
      'UPDATE users SET username = $1, username_lower = $2 WHERE id = $3 RETURNING id, username',
      [newName, newName.toLowerCase(), user.id]
    );
    const updated = r.rows[0];
    const token = getCookie(req, 'sid');
    if (token) {
      sessionCache.set(sha(token), { user: { id: updated.id, username: updated.username }, until: Date.now() + 60000 });
    }
    boardDirty = true;
    scheduleBroadcast();
    res.json({ ok: true, username: updated.username });
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({ error: 'That name is already taken.' });
    }
    console.error(e);
    res.status(500).json({ error: 'Could not change name.' });
  }
});

app.get('/api/me', async (req, res) => {
  const activeShop = getShopWithPrices();
  try {
    const u = await userFromReq(req);
    if (!u) return res.json({ user: null, shop: activeShop, maintenanceMode, chaos: getActiveChaos() });
    await trackUserIp(u.id, getClientIp(req));
    const st = await getUserStatus(u.id);
    const r = await pool.query(
      'SELECT username_lower, clicks, money, skin, name_style, sound, tag, background, banned, hold_reason, hold_id, is_admin FROM users WHERE id = $1',
      [u.id]
    );
    if (!r.rows[0] || r.rows[0].banned) {
      return res.json({ user: null, shop: activeShop, maintenanceMode, chaos: getActiveChaos() });
    }
    const o = await pool.query('SELECT item_id FROM purchases WHERE user_id = $1', [u.id]);
    res.json({
      shop: activeShop,
      maintenanceMode,
      chaos: getActiveChaos(),
      user: {
        username: u.username,
        clicks: Number(r.rows[0].clicks),
        money: Number(r.rows[0].money),
        owned: o.rows.map((x) => x.item_id),
        skin: r.rows[0].skin || null,
        nameStyle: r.rows[0].name_style || null,
        sound: r.rows[0].sound || null,
        tag: r.rows[0].tag || null,
        background: r.rows[0].background || null,
        onHold: st.on_hold,
        holdUntil: st.hold_until,
        holdReason: r.rows[0].hold_reason || null,
        holdId: r.rows[0].hold_id || null,
        isAdmin: st.is_admin,
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/buy', async (req, res) => {
  let user;
  try {
    user = await userFromReq(req);
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'db' });
  }
  if (!user) return res.status(401).json({ error: 'login' });
  const stBuy = await getUserStatus(user.id);
  if (stBuy.banned) return res.status(403).json({ error: 'Your account is banned.' });
  if (stBuy.on_hold) return res.status(403).json({ error: 'Your account is on hold.' });
  if (maintenanceMode && !stBuy.is_admin) {
    return res.status(503).json({ error: 'Maintenance mode is active. Shop is paused.' });
  }

  const item = req.body && req.body.item;
  if (typeof item !== 'string' || !Object.prototype.hasOwnProperty.call(SHOP, item)) {
    return res.status(400).json({ error: 'Unknown item.' });
  }
  const cost = getEffectivePrice(SHOP[item]);
  try {
    const r = await pool.query(
      `WITH spend AS (
         UPDATE users SET money = money - $1::bigint
         WHERE id = $2::int AND money >= $1::bigint
           AND NOT EXISTS (SELECT 1 FROM purchases WHERE user_id = $2::int AND item_id = $3::text)
         RETURNING money
       )
       INSERT INTO purchases (user_id, item_id) SELECT $2::int, $3::text FROM spend
       RETURNING (SELECT money FROM spend) AS money`,
      [cost, user.id, item]
    );
    if (r.rowCount === 1) return res.json({ ok: true, item, price: cost, money: Number(r.rows[0].money) });

    const own = await pool.query('SELECT 1 FROM purchases WHERE user_id = $1 AND item_id = $2', [user.id, item]);
    const m = await pool.query('SELECT money FROM users WHERE id = $1', [user.id]);
    const owned = own.rowCount > 0;
    res.status(owned ? 409 : 402).json({
      error: owned ? 'You already own that.' : 'Not enough money yet.',
      money: Number(m.rows[0].money),
    });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'You already own that.' });
    console.error(e);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

app.post('/api/equip', async (req, res) => {
  let user;
  try {
    user = await userFromReq(req);
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'db' });
  }
  if (!user) return res.status(401).json({ error: 'login' });
  if (!hit('equip:' + user.id, 60, 60000)) {
    return res.status(429).json({ error: 'Slow down a little.' });
  }

  const slot = req.body && req.body.slot;
  const item = req.body && req.body.item;
  const validSlots = { skin: SKINS, name: NAME_STYLES, sfx: SOUNDS, tag: TAGS, bg: BACKGROUNDS };
  if (!Object.prototype.hasOwnProperty.call(validSlots, slot)) {
    return res.status(400).json({ error: 'Unknown slot.' });
  }
  if (item !== null && typeof item !== 'string') return res.status(400).json({ error: 'Unknown item.' });
  if (item !== null && !validSlots[slot].includes(item)) {
    return res.status(400).json({ error: 'Unknown item.' });
  }

  try {
    if (item !== null) {
      const own = await pool.query('SELECT 1 FROM purchases WHERE user_id = $1 AND item_id = $2', [user.id, item]);
      if (own.rowCount === 0) return res.status(403).json({ error: 'You don’t own that yet.' });
    }

    const colMap = { skin: 'skin', name: 'name_style', sfx: 'sound', tag: 'tag', bg: 'background' };
    const col = colMap[slot];
    const r = await pool.query(
      `UPDATE users SET ${col} = $1 WHERE id = $2 RETURNING skin, name_style, sound, tag, background`,
      [item, user.id]
    );

    if (slot === 'name' || slot === 'tag') {
      boardDirty = true;
      scheduleBroadcast();
    }

    const row = r.rows[0];
    res.json({
      ok: true,
      skin: row.skin || null,
      nameStyle: row.name_style || null,
      sound: row.sound || null,
      tag: row.tag || null,
      background: row.background || null,
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

app.post('/api/click', async (req, res) => {
  let user;
  try {
    user = await userFromReq(req);
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'db' });
  }
  if (!user) return res.status(401).json({ error: 'login' });
  const stClick = await getUserStatus(user.id);
  if (stClick.banned) return res.status(403).json({ error: 'banned' });
  if (stClick.on_hold) {
    return res.status(403).json({
      error: 'on_hold',
      onHold: true,
      holdUntil: stClick.hold_until,
      holdId: stClick.hold_id,
    });
  }
  if (maintenanceMode && !stClick.is_admin) {
    return res.status(503).json({ error: 'maintenance' });
  }

  const n = Math.floor(Number(req.body && req.body.count));
  if (!Number.isFinite(n) || n < 1 || n > 1000) return res.status(400).json({ error: 'bad count' });

  const speed = recordClicksAndCheckSpeed(user.id, n);
  if (speed.suspicious) {
    const holdId = generateHoldId();
    const reason = `Suspicious high click rate detected (${speed.clicksInLastSec} clicks/sec).`;
    try {
      await pool.query(
        'UPDATE users SET on_hold = true, hold_reason = $1, hold_id = $2 WHERE id = $3',
        [reason, holdId, user.id]
      );
      clickEvents.delete(user.id);
      return res.status(403).json({
        error: 'on_hold',
        onHold: true,
        holdId,
        holdReason: 'Your account is placed on hold for suspicious activity! Please contact an admin.',
      });
    } catch (e) {
      console.error(e);
      return res.status(500).json({ error: 'db' });
    }
  }

  const c = getActiveChaos();
  const mult = (c.type === 'multiplier' || c.type === 'admin_abuse') ? Math.max(1, Number(c.multiplier) || 1) : 1;
  const gained = n * mult;

  try {
    const r = await pool.query(
      `WITH u AS (UPDATE users SET clicks = clicks + $1, money = money + $1 WHERE id = $2 RETURNING clicks, money),
            c AS (UPDATE counter SET n = n + $1 WHERE id = 1 RETURNING n)
       SELECT (SELECT clicks FROM u) AS mine, (SELECT money FROM u) AS money, (SELECT n FROM c) AS total`,
      [gained, user.id]
    );
    total = Number(r.rows[0].total);
    boardDirty = true;
    scheduleBroadcast();
    res.json({
      total,
      mine: Number(r.rows[0].mine),
      money: Number(r.rows[0].money),
      accepted: n,
      gained,
      multiplier: mult,
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

// ---------- admin endpoints ----------
app.get('/api/admin/audit-log', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  try {
    await loadAuditLogs();
    res.json({ ok: true, logs: auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.get('/api/admin/users', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  try {
    const r = await pool.query(
      `SELECT u.id, u.username, u.clicks, u.money, u.banned, u.on_hold, u.hold_until, u.hold_reason, u.hold_id,
              u.is_admin, u.last_ip, u.ips, u.created_at, u.skin, u.name_style, u.sound, u.tag, u.background,
              COALESCE(array_agg(p.item_id) FILTER (WHERE p.item_id IS NOT NULL), ARRAY[]::text[]) AS owned_items
       FROM users u
       LEFT JOIN purchases p ON p.user_id = u.id
       GROUP BY u.id
       ORDER BY u.clicks DESC, u.id ASC
       LIMIT 100`
    );

    const ipToUsers = new Map();
    const mapped = r.rows.map((u) => {
      const ipList = Array.isArray(u.ips) ? u.ips.filter(Boolean) : [];
      if (u.last_ip && !ipList.includes(u.last_ip)) ipList.unshift(u.last_ip);
      for (const ip of ipList) {
        if (!ipToUsers.has(ip)) ipToUsers.set(ip, new Set());
        ipToUsers.get(ip).add(u.username);
      }
      const onHold = Boolean(u.on_hold) && (!u.hold_until || Date.now() < new Date(u.hold_until).getTime());
      const ownedList = Array.isArray(u.owned_items) ? u.owned_items.filter(Boolean) : [];
      return {
        username: u.username,
        clicks: Number(u.clicks),
        money: Number(u.money),
        banned: Boolean(u.banned),
        onHold,
        holdUntil: u.hold_until ? new Date(u.hold_until).toISOString() : null,
        holdReason: u.hold_reason || null,
        holdId: u.hold_id || null,
        lastIp: u.last_ip || null,
        ips: ipList,
        createdAt: u.created_at ? new Date(u.created_at).toISOString() : null,
        isAdmin: Boolean(u.is_admin) || (ADMIN_USER && u.username.toLowerCase() === ADMIN_USER),
        owned: ownedList,
        equipped: {
          skin: u.skin || null,
          nameStyle: u.name_style || null,
          sound: u.sound || null,
          tag: u.tag || null,
          background: u.background || null,
        },
      };
    });

    const linkedAccounts = [];
    for (const [ip, namesSet] of ipToUsers.entries()) {
      if (namesSet.size > 1) {
        linkedAccounts.push({ ip, users: Array.from(namesSet) });
      }
    }

    res.json({
      users: mapped,
      linkedAccounts,
      ipBans,
      maintenanceMode,
      chaos: getActiveChaos(),
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/maintenance', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const enabled = Boolean(req.body && req.body.enabled);
  try {
    maintenanceMode = enabled;
    await pool.query(
      "INSERT INTO settings (key, value) VALUES ('maintenance_mode', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [JSON.stringify({ enabled, updatedAt: new Date().toISOString() })]
    );
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, 'SET_MAINTENANCE', null, enabled ? 'Enabled maintenance mode' : 'Disabled maintenance mode');
    scheduleBroadcast();
    res.json({ ok: true, maintenanceMode, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/chaos', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const b = req.body || {};
  const eventType = typeof b.eventType === 'string' ? b.eventType : 'none';
  const durationSec = Math.max(5, Math.min(600, Math.trunc(Number(b.durationSec) || 30)));
  const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';

  try {
    if (eventType === 'none' || eventType === 'clear') {
      chaos = { type: null, multiplier: 1, discountPct: 0, expiresAt: 0 };
      await recordAudit(actor, 'CLEAR_CHAOS', null, 'Cleared active chaos event');
    } else if (eventType === 'multiplier') {
      const mult = Math.max(2, Math.min(25, Math.trunc(Number(b.multiplier) || 3)));
      chaos = { type: 'multiplier', multiplier: mult, discountPct: 0, expiresAt: Date.now() + durationSec * 1000 };
      await recordAudit(actor, 'CHAOS_MULTIPLIER', null, `${mult}x clicks for ${durationSec}s`);
    } else if (eventType === 'flash_sale') {
      const discountPct = Math.max(5, Math.min(90, Math.trunc(Number(b.discountPct) || 50)));
      chaos = { type: 'flash_sale', multiplier: 1, discountPct, expiresAt: Date.now() + durationSec * 1000 };
      await recordAudit(actor, 'CHAOS_FLASH_SALE', null, `${discountPct}% shop discount for ${durationSec}s`);
    } else if (eventType === 'click_rain') {
      chaos = { type: 'click_rain', multiplier: 1, discountPct: 0, expiresAt: Date.now() + durationSec * 1000 };
      await recordAudit(actor, 'CHAOS_CLICK_RAIN', null, `Click rain for ${durationSec}s`);
    } else if (eventType === 'ui_chaos') {
      chaos = { type: 'ui_chaos', multiplier: 1, discountPct: 0, expiresAt: Date.now() + durationSec * 1000 };
      await recordAudit(actor, 'CHAOS_UI_EFFECTS', null, `UI chaos for ${durationSec}s`);
    } else if (eventType === 'admin_abuse') {
      const mult = Math.max(2, Math.min(25, Math.trunc(Number(b.multiplier) || 5)));
      chaos = { type: 'admin_abuse', multiplier: mult, discountPct: 0, expiresAt: Date.now() + durationSec * 1000 };
      await recordAudit(actor, 'ADMIN_ABUSE_PARTY', null, `Admin Abuse Party (${mult}x clicks) for ${durationSec}s`);
    } else {
      return res.status(400).json({ error: 'Unknown chaos event type.' });
    }
    scheduleBroadcast();
    res.json({ ok: true, chaos: getActiveChaos(), shop: getShopWithPrices(), auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/ip-ban', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const b = req.body || {};
  const ip = typeof b.ip === 'string' ? b.ip.trim() : '';
  const banned = b.banned !== false;
  const reason = typeof b.reason === 'string' && b.reason.trim() ? b.reason.trim().slice(0, 180) : 'Banned by admin';
  if (!ip) return res.status(400).json({ error: 'IP address required.' });

  try {
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    if (banned) {
      ipBans[ip] = { reason, bannedAt: new Date().toISOString(), by: actor };
      await recordAudit(actor, 'IP_BAN', ip, reason);
    } else {
      delete ipBans[ip];
      await recordAudit(actor, 'IP_UNBAN', ip, 'Removed IP ban');
    }
    await pool.query(
      "INSERT INTO settings (key, value) VALUES ('ip_bans', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [JSON.stringify(ipBans)]
    );
    res.json({ ok: true, ipBans, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/grant', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  const isAdmin = req.body && typeof req.body.isAdmin === 'boolean' ? req.body.isAdmin : true;
  if (!target) return res.status(400).json({ error: 'username required' });
  try {
    const r = await pool.query(
      'UPDATE users SET is_admin = $1 WHERE username_lower = $2 RETURNING id, username, is_admin',
      [isAdmin, target]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, isAdmin ? 'GRANT_ADMIN' : 'REVOKE_ADMIN', r.rows[0].username, isAdmin ? 'Granted admin access' : 'Revoked admin access');
    res.json({ ok: true, user: r.rows[0], auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/ban', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  const banned = req.body && typeof req.body.banned === 'boolean' ? req.body.banned : true;
  if (!target) return res.status(400).json({ error: 'username required' });
  try {
    const r = await pool.query(
      'UPDATE users SET banned = $1 WHERE username_lower = $2 RETURNING id, username, banned',
      [banned, target]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    if (banned) {
      await pool.query('DELETE FROM sessions WHERE user_id = $1', [r.rows[0].id]);
    }
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, banned ? 'BAN_USER' : 'UNBAN_USER', r.rows[0].username, banned ? 'Account banned' : 'Account unbanned');
    boardDirty = true;
    scheduleBroadcast();
    res.json({ ok: true, user: r.rows[0], auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/hold', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  const onHold = req.body && typeof req.body.onHold === 'boolean' ? req.body.onHold : true;
  const minutes = Math.max(0, Math.min(10080, Number(req.body && req.body.minutes) || 0));
  const holdUntil = onHold && minutes > 0 ? new Date(Date.now() + minutes * 60000).toISOString() : null;
  const reason = onHold
    ? ((typeof (req.body && req.body.reason) === 'string' && req.body.reason.trim())
        ? req.body.reason.trim().slice(0, 200)
        : (minutes > 0 ? `Timed suspension (${minutes}m) by admin.` : 'Placed on hold by an admin.'))
    : null;
  const holdId = onHold ? generateHoldId() : null;
  if (!target) return res.status(400).json({ error: 'username required' });
  try {
    const r = await pool.query(
      'UPDATE users SET on_hold = $1, hold_until = $2, hold_reason = $3, hold_id = $4 WHERE username_lower = $5 RETURNING id, username, on_hold, hold_until, hold_reason, hold_id',
      [onHold, holdUntil, reason, holdId, target]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    const durLabel = minutes > 0 ? ` for ${minutes}m` : ' (indefinite)';
    await recordAudit(
      actor,
      onHold ? 'HOLD_USER' : 'UNHOLD_USER',
      r.rows[0].username,
      onHold ? `${reason}${durLabel} (${holdId})` : 'Hold lifted'
    );
    res.json({ ok: true, user: r.rows[0], auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.get('/api/admin/hold-lookup', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const rawId = typeof req.query.id === 'string' ? req.query.id.trim().toUpperCase() : '';
  if (!rawId) return res.status(400).json({ error: 'Enter a hold/ban ID.' });
  try {
    const r = await pool.query(
      'SELECT username, on_hold, hold_until, banned, hold_reason, hold_id FROM users WHERE UPPER(hold_id) = $1',
      [rawId]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'No account found for that ID.' });
    const row = r.rows[0];
    res.json({
      ok: true,
      record: {
        username: row.username,
        holdId: row.hold_id,
        onHold: Boolean(row.on_hold),
        holdUntil: row.hold_until ? new Date(row.hold_until).toISOString() : null,
        banned: Boolean(row.banned),
        reason: row.hold_reason || 'No specific reason recorded.',
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/clicks', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  const delta = Math.trunc(Number(req.body && req.body.delta));
  const syncMoney = req.body && typeof req.body.syncMoney === 'boolean' ? req.body.syncMoney : true;
  if (!target) return res.status(400).json({ error: 'username required' });
  if (!Number.isFinite(delta) || delta === 0) {
    return res.status(400).json({ error: 'Enter a non-zero number of clicks.' });
  }
  try {
    const cur = await pool.query(
      'SELECT id, username, clicks, money FROM users WHERE username_lower = $1',
      [target]
    );
    if (cur.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const row = cur.rows[0];
    const oldClicks = Number(row.clicks);
    const oldMoney = Number(row.money);
    const newClicks = Math.max(0, oldClicks + delta);
    const actualDelta = newClicks - oldClicks;
    const newMoney = syncMoney ? Math.max(0, oldMoney + actualDelta) : oldMoney;

    const u = await pool.query(
      'UPDATE users SET clicks = $1, money = $2 WHERE id = $3 RETURNING id, username, clicks, money',
      [newClicks, newMoney, row.id]
    );
    const c = await pool.query(
      'UPDATE counter SET n = GREATEST(0, n + $1) WHERE id = 1 RETURNING n',
      [actualDelta]
    );
    total = Number(c.rows[0].n);
    boardDirty = true;
    scheduleBroadcast();
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    const signStr = actualDelta >= 0 ? `+${actualDelta}` : `${actualDelta}`;
    await recordAudit(
      actor,
      'ADJUST_CLICKS',
      u.rows[0].username,
      `${signStr} clicks${syncMoney ? ' (money synced)' : ' (clicks only)'}`
    );
    res.json({
      ok: true,
      total,
      auditLogs,
      user: {
        username: u.rows[0].username,
        clicks: Number(u.rows[0].clicks),
        money: Number(u.rows[0].money),
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/announce', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const raw = req.body && typeof req.body.text === 'string' ? req.body.text : '';
  const text = raw.replace(/\s+/g, ' ').trim().slice(0, 180);
  const clear = Boolean(req.body && req.body.clear);
  try {
    if (clear || !text) {
      announcement = null;
      await pool.query("DELETE FROM settings WHERE key = 'announcement'");
      const actor = (await userFromReq(req))?.username || 'Admin';
      await recordAudit(actor, 'CLEAR_ANNOUNCEMENT', null, 'Cleared global banner');
    } else {
      const actor = (await userFromReq(req))?.username || 'Admin';
      announcement = {
        text,
        by: actor,
        updatedAt: new Date().toISOString(),
      };
      await pool.query(
        "INSERT INTO settings (key, value) VALUES ('announcement', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [JSON.stringify(announcement)]
      );
      await recordAudit(actor, 'SET_ANNOUNCEMENT', null, text);
    }
    scheduleBroadcast();
    res.json({ ok: true, announcement, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/wipe-player', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  const code = typeof (req.body && req.body.code) === 'string' ? req.body.code.trim() : '';
  const subtractGlobal = req.body && typeof req.body.subtractGlobal === 'boolean' ? req.body.subtractGlobal : true;
  if (!target) return res.status(400).json({ error: 'Select or enter a player username.' });
  if (code !== WIPE_CODE) {
    return res.status(400).json({ error: `Invalid wipe code. Type ${WIPE_CODE} to confirm.` });
  }
  const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
  try {
    await pool.query('BEGIN');
    const cur = await pool.query(
      'SELECT id, username, clicks, money FROM users WHERE username_lower = $1',
      [target]
    );
    if (cur.rowCount === 0) {
      await pool.query('ROLLBACK');
      return res.status(404).json({ error: 'User not found' });
    }
    const row = cur.rows[0];
    const oldClicks = Math.max(0, Number(row.clicks) || 0);
    const oldMoney = Math.max(0, Number(row.money) || 0);

    await pool.query('DELETE FROM purchases WHERE user_id = $1', [row.id]);
    await pool.query(
      `UPDATE users
       SET clicks = 0,
           money = 0,
           skin = NULL,
           name_style = NULL,
           sound = NULL,
           tag = NULL,
           background = NULL,
           on_hold = false,
           hold_until = NULL,
           hold_reason = NULL,
           hold_id = NULL
       WHERE id = $1`,
      [row.id]
    );

    if (subtractGlobal && oldClicks > 0) {
      const c = await pool.query(
        'UPDATE counter SET n = GREATEST(0, n - $1) WHERE id = 1 RETURNING n',
        [oldClicks]
      );
      total = Number(c.rows[0].n);
    } else {
      const c = await pool.query('SELECT n FROM counter WHERE id = 1');
      total = Number(c.rows[0].n);
    }

    await pool.query('COMMIT');
    clickEvents.delete(row.id);
    boardDirty = true;
    await recordAudit(
      actor,
      'WIPE_PLAYER',
      row.username,
      `Reset clicks (${oldClicks}), money (${oldMoney}), inventory & cosmetics; global counter ${subtractGlobal ? `-${oldClicks}` : 'unchanged'}`
    );
    scheduleBroadcast();
    res.json({
      ok: true,
      total,
      auditLogs,
      user: { username: row.username, clicks: 0, money: 0 },
    });
  } catch (e) {
    try { await pool.query('ROLLBACK'); } catch (_) {}
    console.error('wipe-player error:', e);
    res.status(500).json({ error: 'Player wipe failed.' });
  }
});

app.post('/api/admin/ban-erase', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const b = req.body || {};
  const target = typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
  const code = typeof b.code === 'string' ? b.code.trim() : '';
  const subtractGlobal = typeof b.subtractGlobal === 'boolean' ? b.subtractGlobal : true;
  const banIps = typeof b.banIps === 'boolean' ? b.banIps : true;
  const reason = typeof b.reason === 'string' && b.reason.trim()
    ? b.reason.trim().slice(0, 180)
    : 'Permanently banned and erased by admin';

  if (!target) return res.status(400).json({ error: 'Select or enter a player username.' });
  if (code !== WIPE_CODE) {
    return res.status(400).json({ error: `Invalid code. Type ${WIPE_CODE} to confirm.` });
  }

  const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
  try {
    await pool.query('BEGIN');
    const cur = await pool.query(
      'SELECT id, username, clicks, money, last_ip, ips FROM users WHERE username_lower = $1',
      [target]
    );
    if (cur.rowCount === 0) {
      await pool.query('ROLLBACK');
      return res.status(404).json({ error: 'User not found' });
    }
    const row = cur.rows[0];
    const oldClicks = Math.max(0, Number(row.clicks) || 0);
    const oldMoney = Math.max(0, Number(row.money) || 0);
    const collectedIps = new Set();
    if (Array.isArray(row.ips)) {
      for (const ip of row.ips) {
        if (typeof ip === 'string' && ip.trim() && ip.trim() !== 'unknown') collectedIps.add(ip.trim());
      }
    }
    if (typeof row.last_ip === 'string' && row.last_ip.trim() && row.last_ip.trim() !== 'unknown') {
      collectedIps.add(row.last_ip.trim());
    }

    await pool.query('DELETE FROM purchases WHERE user_id = $1', [row.id]);
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [row.id]);
    await pool.query('DELETE FROM users WHERE id = $1', [row.id]);

    if (subtractGlobal && oldClicks > 0) {
      const c = await pool.query(
        'UPDATE counter SET n = GREATEST(0, n - $1) WHERE id = 1 RETURNING n',
        [oldClicks]
      );
      total = Number(c.rows[0].n);
    } else {
      const c = await pool.query('SELECT n FROM counter WHERE id = 1');
      total = Number(c.rows[0].n);
    }

    const bannedIpList = Array.from(collectedIps);
    if (banIps && bannedIpList.length > 0) {
      for (const ip of bannedIpList) {
        ipBans[ip] = { reason, bannedAt: new Date().toISOString(), by: actor };
      }
      await pool.query(
        "INSERT INTO settings (key, value) VALUES ('ip_bans', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [JSON.stringify(ipBans)]
      );
    }

    await pool.query('COMMIT');
    clickEvents.delete(row.id);
    boardDirty = true;
    const ipSummary = banIps
      ? (bannedIpList.length ? `IPs banned: ${bannedIpList.join(', ')}` : 'no IP recorded to ban')
      : 'IP ban skipped';
    await recordAudit(
      actor,
      'BAN_AND_ERASE_USER',
      row.username,
      `Erased account (${oldClicks} clicks, $${oldMoney}); global ${subtractGlobal ? `-${oldClicks}` : 'unchanged'}; ${ipSummary}`
    );
    scheduleBroadcast();
    res.json({
      ok: true,
      total,
      ipBans,
      auditLogs,
      erasedUsername: row.username,
      bannedIps: banIps ? bannedIpList : [],
    });
  } catch (e) {
    try { await pool.query('ROLLBACK'); } catch (_) {}
    console.error('ban-erase error:', e);
    res.status(500).json({ error: 'Ban and erase failed.' });
  }
});

app.post('/api/admin/set-counter', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const raw = Number(req.body && req.body.value);
  if (!Number.isFinite(raw) || raw < 0) {
    return res.status(400).json({ error: 'Enter a valid non-negative counter value.' });
  }
  const targetVal = Math.min(9000000000000000, Math.trunc(raw));
  try {
    const c = await pool.query('UPDATE counter SET n = $1 WHERE id = 1 RETURNING n', [targetVal]);
    const prev = total;
    total = Number(c.rows[0].n);
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, 'SET_COUNTER', 'GLOBAL', `Set global counter from ${prev} to ${total}`);
    scheduleBroadcast();
    res.json({ ok: true, total, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/money', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  const delta = Math.trunc(Number(req.body && req.body.delta));
  if (!target) return res.status(400).json({ error: 'username required' });
  if (!Number.isFinite(delta) || delta === 0) {
    return res.status(400).json({ error: 'Enter a non-zero money amount.' });
  }
  try {
    const cur = await pool.query(
      'SELECT id, username, money FROM users WHERE username_lower = $1',
      [target]
    );
    if (cur.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const row = cur.rows[0];
    const oldMoney = Number(row.money) || 0;
    const newMoney = Math.max(0, oldMoney + delta);
    const actualDelta = newMoney - oldMoney;
    const u = await pool.query(
      'UPDATE users SET money = $1 WHERE id = $2 RETURNING id, username, clicks, money',
      [newMoney, row.id]
    );
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    const signStr = actualDelta >= 0 ? `+$${actualDelta}` : `-$${Math.abs(actualDelta)}`;
    await recordAudit(actor, 'ADJUST_MONEY', u.rows[0].username, `${signStr} money (balance: $${newMoney})`);
    res.json({
      ok: true,
      auditLogs,
      user: {
        username: u.rows[0].username,
        clicks: Number(u.rows[0].clicks),
        money: Number(u.rows[0].money),
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/inventory', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const b = req.body || {};
  const target = typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
  const item = typeof b.item === 'string' ? b.item.trim() : '';
  const grant = b.grant !== false;
  if (!target) return res.status(400).json({ error: 'username required' });
  if (!item || !Object.prototype.hasOwnProperty.call(SHOP, item)) {
    return res.status(400).json({ error: 'Select a valid shop item.' });
  }
  try {
    const cur = await pool.query('SELECT id, username FROM users WHERE username_lower = $1', [target]);
    if (cur.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const row = cur.rows[0];
    if (grant) {
      await pool.query(
        'INSERT INTO purchases (user_id, item_id) VALUES ($1, $2) ON CONFLICT (user_id, item_id) DO NOTHING',
        [row.id, item]
      );
    } else {
      await pool.query('DELETE FROM purchases WHERE user_id = $1 AND item_id = $2', [row.id, item]);
      const colMap = {
        neon: 'sound', rush: 'sound',
        sfx_arcade: 'sound', sfx_bubble: 'sound', sfx_laser: 'sound', sfx_bass: 'sound',
        skin_ocean: 'skin', skin_forest: 'skin', skin_violet: 'skin', skin_gold: 'skin', skin_rainbow: 'skin',
        name_blue: 'name_style', name_green: 'name_style', name_pink: 'name_style', name_gold: 'name_style', name_rainbow: 'name_style',
        tag_grinder: 'tag', tag_rich: 'tag', tag_pro: 'tag', tag_chill: 'tag', tag_turbo: 'tag', tag_lucky: 'tag',
        bg_sunset: 'background', bg_midnight: 'background', bg_mint: 'background', bg_aurora: 'background',
      };
      const col = colMap[item];
      if (col) {
        await pool.query(`UPDATE users SET ${col} = NULL WHERE id = $1 AND ${col} = $2`, [row.id, item]);
      }
    }
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, grant ? 'GRANT_ITEM' : 'REVOKE_ITEM', row.username, item);
    boardDirty = true;
    scheduleBroadcast();
    res.json({ ok: true, auditLogs, user: { username: row.username } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/sessions-revoke', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const target = typeof (req.body && req.body.username) === 'string'
    ? req.body.username.trim().toLowerCase()
    : '';
  if (!target) return res.status(400).json({ error: 'username required' });
  try {
    const cur = await pool.query('SELECT id, username FROM users WHERE username_lower = $1', [target]);
    if (cur.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const row = cur.rows[0];
    const del = await pool.query('DELETE FROM sessions WHERE user_id = $1', [row.id]);
    for (const [h, entry] of sessionCache.entries()) {
      if (entry && entry.user && entry.user.id === row.id) sessionCache.delete(h);
    }
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, 'REVOKE_SESSIONS', row.username, `Revoked ${del.rowCount} active session(s)`);
    res.json({ ok: true, revoked: del.rowCount, auditLogs, user: { username: row.username } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/ip-ban-update', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const b = req.body || {};
  const ip = typeof b.ip === 'string' ? b.ip.trim() : '';
  const reason = typeof b.reason === 'string' && b.reason.trim() ? b.reason.trim().slice(0, 180) : 'Banned by admin';
  if (!ip || !ipBans[ip]) return res.status(404).json({ error: 'Banned IP not found.' });
  try {
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    ipBans[ip] = Object.assign({}, ipBans[ip], { reason, updatedAt: new Date().toISOString(), updatedBy: actor });
    await pool.query(
      "INSERT INTO settings (key, value) VALUES ('ip_bans', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [JSON.stringify(ipBans)]
    );
    await recordAudit(actor, 'IP_BAN_UPDATE', ip, reason);
    res.json({ ok: true, ipBans, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/reset-password', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const b = req.body || {};
  const target = typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
  const newPassword = typeof b.newPassword === 'string' ? b.newPassword : '';
  if (!target) return res.status(400).json({ error: 'Select or enter a username first.' });
  if (newPassword.length < 8 || newPassword.length > 100) {
    return res.status(400).json({ error: 'New password must be 8–100 characters.' });
  }
  try {
    const cur = await pool.query('SELECT id, username FROM users WHERE username_lower = $1', [target]);
    if (cur.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const row = cur.rows[0];
    const hash = await hashPassword(newPassword);
    await pool.query('UPDATE users SET pass_hash = $1 WHERE id = $2', [hash, row.id]);
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [row.id]);
    for (const [h, entry] of sessionCache.entries()) {
      if (entry && entry.user && entry.user.id === row.id) sessionCache.delete(h);
    }
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, 'RESET_PASSWORD', row.username, 'Reset password & revoked active sessions');
    res.json({ ok: true, auditLogs, user: { username: row.username } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.post('/api/admin/wipe', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const code = typeof (req.body && req.body.code) === 'string' ? req.body.code.trim() : '';
  if (code !== WIPE_CODE) {
    return res.status(400).json({ error: `Invalid wipe code. Type ${WIPE_CODE} to confirm.` });
  }
  const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
  try {
    await pool.query('BEGIN');
    await pool.query('DELETE FROM purchases');
    await pool.query('DELETE FROM sessions');
    await pool.query('DELETE FROM users');
    await pool.query('UPDATE counter SET n = 0 WHERE id = 1');
    await pool.query('COMMIT');

    sessionCache.clear();
    clickEvents.clear();
    total = 0;
    board = [];
    boardDirty = true;
    await recordAudit(actor, 'WIPE_DATA', 'ALL_PLAYERS', `Executed ${WIPE_CODE} full account & counter reset`);
    scheduleBroadcast();
    res.json({ ok: true, total: 0, auditLogs });
  } catch (e) {
    try { await pool.query('ROLLBACK'); } catch (_) {}
    console.error('wipe error:', e);
    res.status(500).json({ error: 'Wipe failed.' });
  }
});

async function init() {
  await pool.query('CREATE TABLE IF NOT EXISTS counter (id INT PRIMARY KEY, n BIGINT NOT NULL DEFAULT 0)');
  await pool.query('ALTER TABLE counter ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ NOT NULL DEFAULT now()');
  await pool.query('INSERT INTO counter (id, n) VALUES (1, 0) ON CONFLICT (id) DO NOTHING');
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    username_lower TEXT NOT NULL UNIQUE,
    pass_hash TEXT NOT NULL,
    clicks BIGINT NOT NULL DEFAULT 0,
    money BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS users_clicks_idx ON users (clicks DESC)');
  await pool.query(`CREATE TABLE IF NOT EXISTS purchases (
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, item_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS audit_logs_id_idx ON audit_logs (id DESC)');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS skin TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS name_style TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS sound TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS tag TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS background TEXT');
  await pool.query(`CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`);
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS banned BOOLEAN NOT NULL DEFAULT false');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS on_hold BOOLEAN NOT NULL DEFAULT false');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS hold_until TIMESTAMPTZ');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS hold_reason TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS hold_id TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT false');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS last_ip TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS ips TEXT[] NOT NULL DEFAULT ARRAY[]::text[]');

  const hasMoney = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'money'");
  if (hasMoney.rowCount === 0) {
    await pool.query('ALTER TABLE users ADD COLUMN money BIGINT NOT NULL DEFAULT 0');
    await pool.query('UPDATE users SET money = clicks');
  }

  const r = await pool.query('SELECT n, started_at FROM counter WHERE id = 1');
  total = Number(r.rows[0].n);
  since = r.rows[0].started_at.toISOString();

  const s = await pool.query("SELECT key, value FROM settings WHERE key IN ('announcement', 'maintenance_mode', 'ip_bans')");
  for (const row of s.rows) {
    try {
      const parsed = JSON.parse(row.value);
      if (row.key === 'announcement' && parsed && typeof parsed.text === 'string' && parsed.text.trim()) {
        announcement = { text: parsed.text.trim(), by: parsed.by || 'Admin', updatedAt: parsed.updatedAt || null };
      } else if (row.key === 'maintenance_mode' && parsed) {
        maintenanceMode = Boolean(parsed.enabled);
      } else if (row.key === 'ip_bans' && parsed && typeof parsed === 'object') {
        ipBans = parsed;
      }
    } catch (_) {}
  }

  await loadBoard();
  await loadAuditLogs();
}

setInterval(() => {
  pool
    .query("DELETE FROM sessions WHERE created_at < now() - interval '30 days'")
    .catch((e) => console.error(e));
}, 24 * 3600 * 1000);

const port = process.env.PORT || 3000;
init()
  .then(() => app.listen(port, '0.0.0.0', () => console.log('listening on ' + port + ', count ' + total)))
  .catch((e) => {
    console.error('startup failed', e);
    process.exit(1);
  });
