const express = require('express');
const { Pool } = require('pg');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '1kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const dbUrl = process.env.DATABASE_URL;
if (!dbUrl) {
  console.error('DATABASE_URL is not set');
  process.exit(1);
}

// Render's internal DB hostname has no dots (no SSL needed); external hosts do.
const host = new URL(dbUrl).hostname;
const local = host === 'localhost' || host === '127.0.0.1';
const pool = new Pool({
  connectionString: dbUrl,
  ssl: host.includes('.') && !local ? { rejectUnauthorized: false } : false,
});

let total = 0;
let since = null;
const clients = new Set();

function payload() {
  return `data: ${JSON.stringify({ total, online: clients.size, since })}\n\n`;
}

let broadcastTimer = null;
function scheduleBroadcast() {
  if (broadcastTimer) return;
  broadcastTimer = setTimeout(() => {
    broadcastTimer = null;
    const msg = payload();
    for (const res of clients) res.write(msg);
  }, 250);
}

// Simple per-IP limit: ~15 clicks/second sustained, bursts up to 30.
const buckets = new Map();
function takeTokens(ip, want) {
  const now = Date.now();
  const b = buckets.get(ip) || { tokens: 30, t: now };
  b.tokens = Math.min(30, b.tokens + ((now - b.t) / 1000) * 15);
  b.t = now;
  const take = Math.min(want, Math.floor(b.tokens));
  b.tokens -= take;
  buckets.set(ip, b);
  return take;
}
setInterval(() => {
  const cutoff = Date.now() - 60000;
  for (const [ip, b] of buckets) if (b.t < cutoff) buckets.delete(ip);
}, 60000);

app.get('/healthz', (req, res) => res.send('ok'));

app.get('/api/count', (req, res) => res.json({ total }));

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

app.post('/api/click', async (req, res) => {
  let n = Math.floor(Number(req.body && req.body.count));
  if (!Number.isFinite(n) || n < 1) return res.status(400).json({ error: 'bad count' });
  n = Math.min(n, 50);
  const take = takeTokens(req.ip, n);
  if (take === 0) return res.json({ total, accepted: 0 });
  try {
    // Atomic increment in Postgres: safe with any number of simultaneous clicks.
    const r = await pool.query('UPDATE counter SET n = n + $1 WHERE id = 1 RETURNING n', [take]);
    total = Number(r.rows[0].n);
    scheduleBroadcast();
    res.json({ total, accepted: take });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'db' });
  }
});

async function init() {
  await pool.query('CREATE TABLE IF NOT EXISTS counter (id INT PRIMARY KEY, n BIGINT NOT NULL DEFAULT 0, started_at TIMESTAMPTZ NOT NULL DEFAULT now())');
  await pool.query('INSERT INTO counter (id, n) VALUES (1, 0) ON CONFLICT (id) DO NOTHING');
  const r = await pool.query('SELECT n, started_at FROM counter WHERE id = 1');
  total = Number(r.rows[0].n);
  since = r.rows[0].started_at.toISOString();
}

const port = process.env.PORT || 3000;
init()
  .then(() => app.listen(port, '0.0.0.0', () => console.log('listening on ' + port + ', count ' + total)))
  .catch((e) => {
    console.error('startup failed', e);
    process.exit(1);
  });
