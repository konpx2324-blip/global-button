const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2kb' }));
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

let total = 0;
let since = null;
let board = [];
let boardDirty = false;
let messages = [];
let chatDirty = false;
let announcement = null;
let auditLogs = [];
let auditDirty = false;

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
  return `data: ${JSON.stringify({ total, online: clients.size, since, board, messages, announcement, auditLogs })}\n\n`;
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

async function loadMessages() {
  const r = await pool.query(
    `SELECT m.id, m.user_id, m.username, m.text, m.reply_to_id, m.created_at,
            u.username AS live_username, u.name_style, u.tag,
            rm.username AS reply_username, ru.username AS reply_live_username, rm.text AS reply_text
     FROM messages m
     LEFT JOIN users u ON u.id = m.user_id
     LEFT JOIN messages rm ON rm.id = m.reply_to_id
     LEFT JOIN users ru ON ru.id = rm.user_id
     ORDER BY m.id DESC
     LIMIT 40`
  );
  messages = r.rows
    .reverse()
    .map((x) => ({
      id: Number(x.id),
      username: (x.user_id && x.live_username) ? x.live_username : x.username,
      text: x.text,
      style: x.name_style || null,
      tag: x.tag || null,
      createdAt: x.created_at ? x.created_at.toISOString() : null,
      replyTo: x.reply_to_id
        ? {
            id: Number(x.reply_to_id),
            username: x.reply_live_username || x.reply_username || 'Unknown',
            text: x.reply_text || 'Message deleted',
          }
        : null,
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
    if (chatDirty) {
      chatDirty = false;
      try {
        await loadMessages();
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
  }, 500);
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
}, 60000);

// ---------- passwords & sessions ----------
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
  const r = await pool.query('SELECT username_lower, banned, on_hold, hold_reason, is_admin FROM users WHERE id = $1', [userId]);
  const row = r.rows[0];
  if (!row) return { banned: false, on_hold: false, hold_reason: null, is_admin: false };
  const admin = Boolean(row.is_admin) || (ADMIN_USER && row.username_lower === ADMIN_USER);
  return { banned: row.banned, on_hold: row.on_hold, hold_reason: row.hold_reason, is_admin: admin };
}

async function canAdmin(req) {
  const key = req.headers['x-admin-key'] || (req.body && req.body.secret);
  if (ADMIN_SECRET && key === ADMIN_SECRET) return true;
  const u = await userFromReq(req);
  if (!u) return false;
  const st = await getUserStatus(u.id);
  return !st.banned && st.is_admin;
}

const NAME_RE = /^[A-Za-z0-9_]{3,16}$/;

const SHOP = {
  neon: 5000,
  rush: 5000,
  empire: 5000,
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

app.post('/api/chat', async (req, res) => {
  let user;
  try {
    user = await userFromReq(req);
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'db' });
  }
  if (!user) return res.status(401).json({ error: 'Log in to chat.' });
  const stChat = await getUserStatus(user.id);
  if (stChat.banned) return res.status(403).json({ error: 'Your account is banned.' });
  if (stChat.on_hold) return res.status(403).json({ error: 'Your account is on hold.' });
  if (!hit('chat:' + user.id, 12, 15000)) {
    return res.status(429).json({ error: 'Slow down a bit before sending more messages.' });
  }

  const raw = req.body && typeof req.body.text === 'string' ? req.body.text : '';
  const text = raw.replace(/\s+/g, ' ').trim();
  if (!text) return res.status(400).json({ error: 'Message cannot be empty.' });
  if (text.length > 200) return res.status(400).json({ error: 'Message must be 200 characters or less.' });

  let replyToId = null;
  const rawReplyId = req.body && req.body.replyToId;
  if (rawReplyId !== undefined && rawReplyId !== null) {
    const parsedId = Number(rawReplyId);
    if (!Number.isInteger(parsedId) || parsedId <= 0) {
      return res.status(400).json({ error: 'Invalid reply target.' });
    }
    const found = await pool.query('SELECT id FROM messages WHERE id = $1', [parsedId]);
    if (found.rowCount === 0) {
      return res.status(404).json({ error: 'The message you tried to reply to no longer exists.' });
    }
    replyToId = parsedId;
  }

  try {
    await pool.query(
      'INSERT INTO messages (user_id, username, text, reply_to_id) VALUES ($1, $2, $3, $4)',
      [user.id, user.username, text, replyToId]
    );
    await loadMessages();
    chatDirty = true;
    scheduleBroadcast();
    res.json({ ok: true, messages });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Could not save message.' });
  }
});

app.post('/api/signup', async (req, res) => {
  const { username, password } = cred(req);
  if (!NAME_RE.test(username)) {
    return res.status(400).json({ error: 'Name must be 3–16 letters, numbers or underscores.' });
  }
  if (password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: 'Password must be 8–100 characters.' });
  }
  try {
    const hash = await hashPassword(password);
    const r = await pool.query(
      'INSERT INTO users (username, username_lower, pass_hash) VALUES ($1, $2, $3) RETURNING id, username, clicks, money',
      [username, username.toLowerCase(), hash]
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
  if (!hit('login:' + req.ip, 20, 600000)) {
    return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  }
  const { username, password } = cred(req);
  if (!username || !password || password.length > 100) {
    return res.status(401).json({ error: 'Wrong name or password.' });
  }
  try {
    const r = await pool.query(
      'SELECT id, username, pass_hash, clicks, money FROM users WHERE username_lower = $1',
      [username.toLowerCase()]
    );
    const u = r.rows[0];
    let ok = false;
    if (u) ok = await checkPassword(password, u.pass_hash);
    else await scrypt(password, 'dummy-salt-16byt', 64);
    if (!ok) return res.status(401).json({ error: 'Wrong name or password.' });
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
    await pool.query('UPDATE messages SET username = $1 WHERE user_id = $2', [updated.username, updated.id]);
    boardDirty = true;
    chatDirty = true;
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
  try {
    const u = await userFromReq(req);
    if (!u) return res.json({ user: null, shop: SHOP });
    const r = await pool.query('SELECT username_lower, clicks, money, skin, name_style, sound, tag, background, banned, on_hold, hold_reason, hold_id, is_admin FROM users WHERE id = $1', [u.id]);
    if (!r.rows[0] || r.rows[0].banned) return res.json({ user: null, shop: SHOP });
    const o = await pool.query('SELECT item_id FROM purchases WHERE user_id = $1', [u.id]);
    const admin = Boolean(r.rows[0].is_admin) || (ADMIN_USER && r.rows[0].username_lower === ADMIN_USER);
    res.json({
      shop: SHOP,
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
        onHold: Boolean(r.rows[0].on_hold),
        holdReason: r.rows[0].hold_reason || null,
        holdId: r.rows[0].hold_id || null,
        isAdmin: admin,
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

  const item = req.body && req.body.item;
  if (typeof item !== 'string' || !Object.prototype.hasOwnProperty.call(SHOP, item)) {
    return res.status(400).json({ error: 'Unknown item.' });
  }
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
      [SHOP[item], user.id, item]
    );
    if (r.rowCount === 1) return res.json({ ok: true, item, money: Number(r.rows[0].money) });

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
      chatDirty = true;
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
  if (stClick.on_hold) return res.status(403).json({ error: 'on_hold' });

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

  try {
    const r = await pool.query(
      `WITH u AS (UPDATE users SET clicks = clicks + $1, money = money + $1 WHERE id = $2 RETURNING clicks, money),
            c AS (UPDATE counter SET n = n + $1 WHERE id = 1 RETURNING n)
       SELECT (SELECT clicks FROM u) AS mine, (SELECT money FROM u) AS money, (SELECT n FROM c) AS total`,
      [n, user.id]
    );
    total = Number(r.rows[0].total);
    boardDirty = true;
    scheduleBroadcast();
    res.json({ total, mine: Number(r.rows[0].mine), money: Number(r.rows[0].money), accepted: n });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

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
      'SELECT username, clicks, money, banned, on_hold, hold_reason, hold_id, is_admin FROM users ORDER BY clicks DESC, id ASC LIMIT 50'
    );
    res.json({
      users: r.rows.map((u) => ({
        username: u.username,
        clicks: Number(u.clicks),
        money: Number(u.money),
        banned: Boolean(u.banned),
        onHold: Boolean(u.on_hold),
        holdReason: u.hold_reason || null,
        holdId: u.hold_id || null,
        isAdmin: Boolean(u.is_admin) || (ADMIN_USER && u.username.toLowerCase() === ADMIN_USER),
      })),
    });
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
  const reason = onHold
    ? ((typeof (req.body && req.body.reason) === 'string' && req.body.reason.trim())
        ? req.body.reason.trim().slice(0, 200)
        : 'Placed on hold by an admin.')
    : null;
  const holdId = onHold ? generateHoldId() : null;
  if (!target) return res.status(400).json({ error: 'username required' });
  try {
    const r = await pool.query(
      'UPDATE users SET on_hold = $1, hold_reason = $2, hold_id = $3 WHERE username_lower = $4 RETURNING id, username, on_hold, hold_reason, hold_id',
      [onHold, reason, holdId, target]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(
      actor,
      onHold ? 'HOLD_USER' : 'UNHOLD_USER',
      r.rows[0].username,
      onHold ? `${reason} (${holdId})` : 'Hold lifted'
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
      'SELECT username, on_hold, banned, hold_reason, hold_id FROM users WHERE UPPER(hold_id) = $1',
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
    if (clear || !text) {
      const actor = (await userFromReq(req))?.username || 'Admin';
      await recordAudit(actor, 'CLEAR_ANNOUNCEMENT', null, 'Cleared global banner');
    }
    scheduleBroadcast();
    res.json({ ok: true, announcement, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

app.delete('/api/admin/messages/:id', async (req, res) => {
  if (!(await canAdmin(req))) return res.status(403).json({ error: 'Forbidden' });
  const msgId = Number(req.params.id);
  if (!Number.isInteger(msgId) || msgId <= 0) {
    return res.status(400).json({ error: 'Invalid message id' });
  }
  try {
    const r = await pool.query('DELETE FROM messages WHERE id = $1 RETURNING id, username, text', [msgId]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'Message not found' });
    const deletedMsg = r.rows[0];
    const actor = (await userFromReq(req))?.username || 'SecretKeyAdmin';
    await recordAudit(actor, 'DELETE_MESSAGE', deletedMsg.username, `#${msgId}: "${String(deletedMsg.text).slice(0, 80)}"`);
    await loadMessages();
    chatDirty = true;
    scheduleBroadcast();
    res.json({ ok: true, id: msgId, messages, auditLogs });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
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
  await pool.query(`CREATE TABLE IF NOT EXISTS messages (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE SET NULL,
    username TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS messages_id_idx ON messages (id DESC)');
  await pool.query('ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to_id INT REFERENCES messages(id) ON DELETE SET NULL');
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
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS hold_reason TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS hold_id TEXT');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT false');

  const hasMoney = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'money'");
  if (hasMoney.rowCount === 0) {
    await pool.query('ALTER TABLE users ADD COLUMN money BIGINT NOT NULL DEFAULT 0');
    await pool.query('UPDATE users SET money = clicks');
  }

  const r = await pool.query('SELECT n, started_at FROM counter WHERE id = 1');
  total = Number(r.rows[0].n);
  since = r.rows[0].started_at.toISOString();
  const s = await pool.query("SELECT value FROM settings WHERE key = 'announcement'");
  if (s.rowCount > 0) {
    try {
      const parsed = JSON.parse(s.rows[0].value);
      if (parsed && typeof parsed.text === 'string' && parsed.text.trim()) {
        announcement = { text: parsed.text.trim(), by: parsed.by || 'Admin', updatedAt: parsed.updatedAt || null };
      }
    } catch (_) {}
  }
  await loadBoard();
  await loadMessages();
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
