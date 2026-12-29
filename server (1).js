// SURVION FIGHT VPS server — zero dependencies, Node.js lang kailangan.
// Run:  node server.js          (PORT=8080 default)
// Features: /health, /leaderboard (+submit), /update.json, /Survion-Fight.apk,
// accounts (/auth/register, /auth/login, /profile), WebSocket /ws matchmaking queue + room codes + relay.
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Math.floor(+process.env.PORT) || 8080;
const HOST = process.env.HOST || '0.0.0.0';
const SEASON = Math.floor(+process.env.SEASON) || 1;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const DATA_FILE = path.join(__dirname, 'data.json');
const ACCOUNTS_FILE = path.join(__dirname, 'accounts.json');
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days session
const PUBLIC_DIR = path.join(__dirname, 'public');

// ---------- leaderboard storage ----------
let board = {}; // playerId -> entry
try { board = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) || {}; } catch (e) { board = {}; }
let saveTimer = null;
function saveBoard() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try { fs.writeFileSync(DATA_FILE + '.tmp', JSON.stringify(board)); fs.renameSync(DATA_FILE + '.tmp', DATA_FILE); }
    catch (e) { console.error('save failed', e.message); }
  }, 250);
}
const clampInt = (v, max) => Math.max(0, Math.min(max, Math.floor(+v) || 0));
function entries() {
  return Object.values(board).sort((a, b) => b.points - a.points || b.wins - a.wins).slice(0, 100);
}

// ---------- accounts storage (separate file, leaderboard untouched) ----------
let accounts = { users: {}, sessions: {} }; // users: lowerUsername -> record; sessions: sha256(token) -> {u, exp}
try {
  const a = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, 'utf8'));
  if (a && typeof a === 'object') accounts = { users: a.users || {}, sessions: a.sessions || {} };
} catch (e) { accounts = { users: {}, sessions: {} }; }
let accSaveTimer = null;
function saveAccounts() {
  clearTimeout(accSaveTimer);
  accSaveTimer = setTimeout(() => {
    try { fs.writeFileSync(ACCOUNTS_FILE + '.tmp', JSON.stringify(accounts)); fs.renameSync(ACCOUNTS_FILE + '.tmp', ACCOUNTS_FILE); }
    catch (e) { console.error('accounts save failed', e.message); }
  }, 200);
}
function hashPassword(password, salt) {
  return crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
}
function newSession(lower) {
  const token = crypto.randomBytes(32).toString('base64url');
  const th = crypto.createHash('sha256').update(token).digest('hex');
  accounts.sessions[th] = { u: lower, exp: Date.now() + TOKEN_TTL_MS };
  saveAccounts();
  return token;
}
function authUser(req) {
  const h = String(req.headers['authorization'] || '');
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const th = crypto.createHash('sha256').update(m[1].trim()).digest('hex');
  const s = accounts.sessions[th];
  if (!s || s.exp < Date.now()) { if (s) { delete accounts.sessions[th]; saveAccounts(); } return null; }
  return accounts.users[s.u] || null;
}
// simple per-IP rate limit for auth endpoints
const authHits = new Map(); // ip -> [timestamps]
function authRateLimited(req) {
  const ip = String(req.socket.remoteAddress || '?');
  const now = Date.now();
  const arr = (authHits.get(ip) || []).filter(ts => now - ts < 10 * 60 * 1000);
  arr.push(now);
  authHits.set(ip, arr);
  if (authHits.size > 5000) authHits.clear();
  return arr.length > 30; // 30 auth tries / 10 min / IP
}
const cleanStr = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, n);
function sanitizeProfile(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return {};
  const out = {};
  out.displayName = cleanStr(p.displayName, 24) || 'PLAYER';
  out.level = clampInt(p.level, 100000);
  out.points = clampInt(p.points, 10000000);
  out.bestPoints = Math.max(out.points, clampInt(p.bestPoints, 10000000));
  out.rankTier = cleanStr(p.rankTier, 24);
  out.wins = clampInt(p.wins, 1000000); out.losses = clampInt(p.losses, 1000000);
  out.kills = clampInt(p.kills, 10000000); out.deaths = clampInt(p.deaths, 10000000);
  out.coins = clampInt(p.coins, 100000000); out.diamonds = clampInt(p.diamonds, 10000000);
  out.unlocked = Array.isArray(p.unlocked) ? [...new Set(p.unlocked.map(v => Math.floor(+v)).filter(v => v >= 0 && v < 64))].slice(0, 64) : [];
  out.skinsOwned = {};
  if (p.skinsOwned && typeof p.skinsOwned === 'object') {
    for (const k of Object.keys(p.skinsOwned).slice(0, 64)) {
      const hero = Math.floor(+k);
      if (!(hero >= 0 && hero < 64) || !Array.isArray(p.skinsOwned[k])) continue;
      const tiers = [...new Set(p.skinsOwned[k].map(v => Math.floor(+v)).filter(v => v >= 1 && v <= 4))];
      if (tiers.length) out.skinsOwned[hero] = tiers;
    }
  }
  out.skinSel = {};
  if (p.skinSel && typeof p.skinSel === 'object') {
    for (const k of Object.keys(p.skinSel).slice(0, 64)) {
      const hero = Math.floor(+k), tier = Math.floor(+p.skinSel[k]);
      if (hero >= 0 && hero < 64 && tier >= 1 && tier <= 4 && (out.skinsOwned[hero] || []).includes(tier)) out.skinSel[hero] = tier;
    }
  }
  out.sel = Math.max(0, Math.min(63, Math.floor(+p.sel) || 0));
  out.avatar = Math.max(0, Math.min(63, Math.floor(+p.avatar) || 0));
  out.frame = cleanStr(p.frame, 24);
  out.clanTag = cleanStr(p.clanTag, 5).toUpperCase().replace(/[^A-Z0-9]/g, '');
  out.clanName = cleanStr(p.clanName, 24);
  return out;
}
function publicAccount(u) {
  return { username: u.username, displayName: u.displayName, profile: u.profile || {}, createdAt: u.createdAt };
}

// ---------- HTTP ----------
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req, cb, maxSize) {
  let data = '', size = 0;
  const limit = maxSize || 65536;
  req.on('data', c => { size += c.length; if (size > limit) { req.destroy(); return; } data += c; });
  req.on('end', () => { try { cb(JSON.parse(data || '{}')); } catch (e) { cb(null); } });
  req.on('error', () => cb(null));
}
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,x-admin-token,Authorization' });
    return res.end();
  }
  if (url.pathname === '/health') {
    return sendJson(res, 200, { ok: true, name: 'SURVION FIGHT VPS', version: '2.0', season: SEASON, online: clients.size, queued: queue.length, accounts: Object.keys(accounts.users).length, rooms: rooms.size });
  }
  if (url.pathname === '/auth/register' && req.method === 'POST') {
    if (authRateLimited(req)) return sendJson(res, 429, { ok: false, error: 'Masyadong maraming try. Hintay muna ilang minuto.' });
    return readBody(req, body => {
      if (!body) return sendJson(res, 400, { ok: false, error: 'invalid body' });
      const username = cleanStr(body.username, 20);
      const password = String(body.password || '');
      if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return sendJson(res, 400, { ok: false, error: 'Username: 3-20 letters/numbers/underscore lang.' });
      if (password.length < 6 || password.length > 64) return sendJson(res, 400, { ok: false, error: 'Password: 6-64 characters.' });
      const lower = username.toLowerCase();
      if (accounts.users[lower]) return sendJson(res, 409, { ok: false, error: 'Username taken na. Pili iba o mag-LOGIN.' });
      const salt = crypto.randomBytes(16).toString('hex');
      const displayName = cleanStr(body.displayName, 24) || username;
      const profile = sanitizeProfile(body.profile);
      if (!profile.displayName || profile.displayName === 'PLAYER') profile.displayName = displayName;
      accounts.users[lower] = {
        username, displayName, salt, hash: hashPassword(password, salt),
        profile, createdAt: Date.now(), updatedAt: Date.now()
      };
      const token = newSession(lower);
      saveAccounts();
      console.log('account registered:', username);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(accounts.users[lower]) });
    }, 32768);
  }
  if (url.pathname === '/auth/login' && req.method === 'POST') {
    if (authRateLimited(req)) return sendJson(res, 429, { ok: false, error: 'Masyadong maraming try. Hintay muna ilang minuto.' });
    return readBody(req, body => {
      if (!body) return sendJson(res, 400, { ok: false, error: 'invalid body' });
      const lower = cleanStr(body.username, 20).toLowerCase();
      const password = String(body.password || '');
      const u = accounts.users[lower];
      let okPass = false;
      if (u && password.length <= 64) {
        const cand = Buffer.from(hashPassword(password, u.salt), 'hex');
        const real = Buffer.from(u.hash, 'hex');
        okPass = cand.length === real.length && crypto.timingSafeEqual(cand, real);
      }
      if (!u || !okPass) return sendJson(res, 401, { ok: false, error: 'Mali username o password.' });
      const token = newSession(lower);
      console.log('account login:', u.username);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(u) });
    }, 4096);
  }
  if (url.pathname === '/auth/logout' && req.method === 'POST') {
    const h = String(req.headers['authorization'] || '');
    const m = h.match(/^Bearer\s+(.+)$/i);
    if (m) {
      const th = crypto.createHash('sha256').update(m[1].trim()).digest('hex');
      if (accounts.sessions[th]) { delete accounts.sessions[th]; saveAccounts(); }
    }
    return sendJson(res, 200, { ok: true });
  }
  if (url.pathname === '/profile' && req.method === 'GET') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Hindi naka-login o expired na session. Login ulit.' });
    return sendJson(res, 200, { ok: true, account: publicAccount(u) });
  }
  if (url.pathname === '/profile' && req.method === 'POST') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Hindi naka-login o expired na session. Login ulit.' });
    return readBody(req, body => {
      if (!body || !body.profile) return sendJson(res, 400, { ok: false, error: 'profile required' });
      u.profile = sanitizeProfile(body.profile);
      if (u.profile.displayName) u.displayName = u.profile.displayName;
      u.updatedAt = Date.now();
      saveAccounts();
      return sendJson(res, 200, { ok: true, account: publicAccount(u) });
    }, 32768);
  }
  if (url.pathname === '/leaderboard' && req.method === 'GET') {
    return sendJson(res, 200, { season: SEASON, entries: entries() });
  }
  if (url.pathname === '/leaderboard/submit' && req.method === 'POST') {
    return readBody(req, body => {
      if (!body || !body.playerId) return sendJson(res, 400, { ok: false, error: 'playerId required' });
      const id = String(body.playerId).slice(0, 40);
      board[id] = {
        playerId: id,
        name: String(body.name || 'PLAYER').slice(0, 24),
        points: clampInt(body.points, 1000000),
        wins: clampInt(body.wins, 1000000), losses: clampInt(body.losses, 1000000),
        kills: clampInt(body.kills, 1000000), deaths: clampInt(body.deaths, 1000000),
        hero: String(body.hero || '').slice(0, 24),
        updatedAt: Date.now()
      };
      saveBoard();
      const list = entries();
      return sendJson(res, 200, { ok: true, season: SEASON, position: list.findIndex(e => e.playerId === id) + 1, entries: list });
    });
  }
  if (url.pathname === '/admin/reset-season' && req.method === 'POST') {
    if (!ADMIN_TOKEN || req.headers['x-admin-token'] !== ADMIN_TOKEN) return sendJson(res, 403, { ok: false, error: 'forbidden' });
    board = {}; saveBoard();
    return sendJson(res, 200, { ok: true, note: 'leaderboard cleared; taasan SEASON env at i-restart para bagong season' });
  }
  if (url.pathname === '/update.json') {
    const f = path.join(PUBLIC_DIR, 'update.json');
    if (fs.existsSync(f)) { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' }); return fs.createReadStream(f).pipe(res); }
    return sendJson(res, 200, { versionCode: 36, versionName: '4.5', apkUrl: '/Survion-Fight.apk', notes: 'Ilagay ang bagong APK sa public/Survion-Fight.apk at i-edit ang public/update.json.' });
  }
  if (url.pathname === '/Survion-Fight.apk') {
    const f = path.join(PUBLIC_DIR, 'Survion-Fight.apk');
    if (!fs.existsSync(f)) return sendJson(res, 404, { ok: false, error: 'APK wala pa sa public/ folder ng server' });
    res.writeHead(200, { 'Content-Type': 'application/vnd.android.package-archive', 'Content-Length': fs.statSync(f).size, 'Access-Control-Allow-Origin': '*' });
    return fs.createReadStream(f).pipe(res);
  }
  if (url.pathname === '/') {
    if ((req.headers.accept || '').includes('application/json')) return sendJson(res, 200, { ok: true, name: 'SURVION FIGHT VPS', endpoints: ['/health', '/leaderboard', 'POST /leaderboard/submit', 'POST /auth/register', 'POST /auth/login', 'GET/POST /profile', '/update.json', '/Survion-Fight.apk', 'WS /ws'] });
    const html = '<!DOCTYPE html><html lang="tl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SURVION FIGHT VPS</title><style>'
      + '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(1000px 600px at 50% -10%,#3b1d7a,#0b0620 65%);color:#fff;font-family:system-ui,Segoe UI,Roboto,sans-serif;padding:20px}'
      + '.card{width:100%;max-width:460px;background:rgba(16,12,44,.88);border:2px solid #ffb020;border-radius:22px;padding:28px 24px;text-align:center;box-shadow:0 18px 50px rgba(0,0,0,.55)}'
      + 'h1{margin:0;font-size:34px;letter-spacing:1px;font-style:italic}h1 span{color:#ff7a1a}.sub{color:#bcd2ff;margin:6px 0 18px;font-weight:700}'
      + '.live{display:inline-block;background:#123d22;color:#3dff7c;border:1px solid #3dff7c;border-radius:999px;padding:7px 16px;font-weight:900;letter-spacing:1px}'
      + '.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:20px 0}.stat{background:#171243;border:1px solid #35508f;border-radius:14px;padding:14px 6px}.num{font-size:28px;font-weight:900;color:#ffd24d}.lbl{color:#9fb6e8;font-size:12px;font-weight:800;letter-spacing:1px}'
      + '.note{color:#bcd2ff;font-size:14px;line-height:1.55}.foot{margin-top:16px;color:#7d8fc9;font-size:12px}'
      + '</style></head><body><div class="card"><h1>SURVION <span>FIGHT</span></h1><div class="sub">🥊 Online Server</div>'
      + '<div class="live">● SERVER ONLINE</div>'
      + '<div class="grid"><div class="stat"><div class="num" id="online">–</div><div class="lbl">PLAYERS ONLINE</div></div>'
      + '<div class="stat"><div class="num" id="queued">–</div><div class="lbl">IN MATCHMAKING</div></div>'
      + '<div class="stat"><div class="num" id="rooms">–</div><div class="lbl">OPEN ROOMS</div></div>'
      + '<div class="stat"><div class="num" id="accounts">–</div><div class="lbl">ACCOUNTS</div></div></div>'
      + '<div class="note">Open mo ang <b>SURVION FIGHT</b> app → <b>🌐 ONLINE PLAY</b> → <b>🔎 START MATCHMAKING</b> o <b>CREATE ROOM</b>.</div>'
      + '<div class="foot">SURVION FIGHT VPS v2.0 • Season ' + SEASON + '</div></div>'
      + '<script>function upd(){fetch("/health").then(r=>r.json()).then(d=>{["online","queued","rooms","accounts"].forEach(k=>document.getElementById(k).textContent=d[k])}).catch(()=>{})}upd();setInterval(upd,5000)</script>'
      + '</body></html>';
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
    return res.end(html);
  }
  return sendJson(res, 404, { ok: false, error: 'not found' });
});

// ---------- WebSocket (RFC6455, no dependencies) ----------
const clients = new Set();
let queue = [];
const rooms = new Map(); // code -> host client (waiting for guest)
const ROOM_TTL_MS = 10 * 60 * 1000;
function makeRoomCode() {
  const chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  for (let tries = 0; tries < 50; tries++) {
    let code = '';
    for (let i = 0; i < 6; i++) code += chars[crypto.randomInt(chars.length)];
    if (!rooms.has(code)) return code;
  }
  return null;
}
function clearRoom(client) {
  if (client.roomCode && rooms.get(client.roomCode) === client) rooms.delete(client.roomCode);
  client.roomCode = null;
}
function clientInfo(m) {
  return {
    playerId: String(m.playerId || '').slice(0, 40),
    name: String(m.name || 'PLAYER').slice(0, 24),
    hero: Math.max(0, Math.min(16, Math.floor(+m.hero) || 0)),
    skin: Math.max(0, Math.min(4, Math.floor(+m.skin) || 0)),
    points: clampInt(m.points, 1000000),
    mode: [1,2,4].includes(+m.mode) ? +m.mode : 1,
    map: (m.map>=-1&&m.map<6)?Math.floor(m.map):-1
  };
}
function pairClients(host, guest) {
  host.peer = guest; guest.peer = host;
  const mode = (host.info && host.info.mode) || 1;
  wsSendObj(host, { t: 'match', role: 'host', peerName: guest.info.name, peerHero: guest.info.hero, peerSkin: guest.info.skin || 0, mode });
  wsSendObj(guest, { t: 'match', role: 'guest', peerName: host.info.name, peerHero: host.info.hero, peerSkin: host.info.skin || 0, mode });
  console.log('match:', mode + 'v' + mode, host.info.name, 'vs', guest.info.name);
}
function wsAccept(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function wsSend(sock, text) {
  if (sock.destroyed) return;
  const payload = Buffer.from(text);
  let header;
  if (payload.length < 126) { header = Buffer.from([0x81, payload.length]); }
  else if (payload.length < 65536) { header = Buffer.alloc(4); header[0] = 0x81; header[1] = 126; header.writeUInt16BE(payload.length, 2); }
  else { header = Buffer.alloc(10); header[0] = 0x81; header[1] = 127; header.writeBigUInt64BE(BigInt(payload.length), 2); }
  try { sock.write(Buffer.concat([header, payload])); } catch (e) {}
}
function wsSendObj(client, obj) { wsSend(client.sock, JSON.stringify(obj)); }

server.on('upgrade', (req, sock) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws' || !req.headers['sec-websocket-key']) { sock.destroy(); return; }
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAccept(req.headers['sec-websocket-key']) + '\r\n\r\n');
  sock.setNoDelay(true);
  const client = { sock, buf: Buffer.alloc(0), frag: [], peer: null, queued: false, info: null, alive: true, roomCode: null };
  clients.add(client);

  sock.on('data', chunk => {
    client.buf = Buffer.concat([client.buf, chunk]);
    while (true) {
      const buf = client.buf;
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0, opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126) { if (buf.length < off + 2) return; len = buf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (buf.length < off + 8) return; len = Number(buf.readBigUInt64BE(off)); off += 8; }
      if (len > 1048576) { sock.destroy(); return; }
      let mask = null;
      if (masked) { if (buf.length < off + 4) return; mask = buf.slice(off, off + 4); off += 4; }
      if (buf.length < off + len) return;
      let payload = buf.slice(off, off + len);
      client.buf = buf.slice(off + len);
      if (mask) { payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]; }
      if (opcode === 0x8) { try { sock.end(); } catch (e) {} return; }         // close
      if (opcode === 0x9) { // ping -> pong
        const h = Buffer.from([0x8a, Math.min(payload.length, 125)]);
        try { sock.write(Buffer.concat([h, payload.slice(0, 125)])); } catch (e) {}
        continue;
      }
      if (opcode === 0x1 || opcode === 0x0) {
        client.frag.push(payload);
        if (!fin) continue;
        const text = Buffer.concat(client.frag).toString('utf8');
        client.frag = [];
        onMessage(client, text);
      }
    }
  });
  const cleanup = () => {
    if (!clients.has(client)) return;
    clients.delete(client);
    queue = queue.filter(c => c !== client);
    clearRoom(client);
    if (client.peer) { wsSendObj(client.peer, { t: 'peer-left' }); client.peer.peer = null; client.peer = null; }
  };
  sock.on('close', cleanup);
  sock.on('error', cleanup);
});

function onMessage(client, text) {
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (m.t === 'queue') {
    if (client.peer || client.queued || client.roomCode) return;
    client.info = clientInfo(m);
    const other = queue.find(c => c !== client && !c.sock.destroyed && (c.info.mode||1) === client.info.mode); // same mode lang mag-match
    if (other) {
      queue = queue.filter(c => c !== other);
      other.queued = false;
      pairClients(other, client); // nauna sa queue = host
    } else {
      client.queued = true;
      queue.push(client);
      wsSendObj(client, { t: 'queued', position: queue.length });
    }
    return;
  }
  if (m.t === 'createRoom') {
    if (client.peer || client.queued || client.roomCode) { wsSendObj(client, { t: 'roomError', error: 'May active queue/room ka na. Cancel muna.' }); return; }
    client.info = clientInfo(m);
    const code = makeRoomCode();
    if (!code) { wsSendObj(client, { t: 'roomError', error: 'Hindi makagawa ng room ngayon. Try ulit.' }); return; }
    client.roomCode = code;
    client.roomExp = Date.now() + ROOM_TTL_MS;
    rooms.set(code, client);
    wsSendObj(client, { t: 'roomCreated', code, mode: client.info.mode });
    console.log('room created:', code, client.info.name, client.info.mode + 'v' + client.info.mode);
    return;
  }
  if (m.t === 'joinRoom') {
    if (client.peer || client.queued || client.roomCode) { wsSendObj(client, { t: 'roomError', error: 'May active queue/room ka na. Cancel muna.' }); return; }
    const code = String(m.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6);
    const host = rooms.get(code);
    if (!host || host.sock.destroyed || (host.roomExp && host.roomExp < Date.now())) {
      if (host) clearRoom(host);
      wsSendObj(client, { t: 'roomError', error: 'Room code hindi mahanap o expired na. Check code ng host.' });
      return;
    }
    if (host === client) { wsSendObj(client, { t: 'roomError', error: 'Sarili mong room yan. Share code sa friend.' }); return; }
    if (host.peer) { wsSendObj(client, { t: 'roomError', error: 'Room full na.' }); return; }
    client.info = clientInfo(m);
    rooms.delete(code);
    host.roomCode = null;
    pairClients(host, client); // room creator = host (authoritative, same relay as queue)
    return;
  }
  if (m.t === 'cancel') {
    queue = queue.filter(c => c !== client);
    client.queued = false;
    clearRoom(client);
    return;
  }
  // game messages: relay sa kalaban (hello/hero/start/input/act/state/end/rematch/bye)
  if (client.peer && !client.peer.sock.destroyed) wsSend(client.peer.sock, text);
}

server.listen(PORT, HOST, () => {
  console.log('SURVION FIGHT VPS server listening on http://' + HOST + ':' + PORT + '  (season ' + SEASON + ')');
  console.log('Health: /health  Accounts: /auth/*  Leaderboard: /leaderboard  Update: /update.json  Matchmaking+rooms: WS /ws');
});
