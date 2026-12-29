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
const ADMIN_KEY = process.env.ADMIN_KEY || ''; // owner website key — set sa Render env, never hardcode
const DATA_FILE = path.join(__dirname, 'data.json');
const ACCOUNTS_FILE = path.join(__dirname, 'accounts.json');
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days session
const PUBLIC_DIR = path.join(__dirname, 'public');
const APK_VERSION_CODE = 99;
const APK_VERSION_NAME = '10.8';
const APK_SIZE_LABEL = '650 KB';
function findApk() {
  const candidates = [path.join(__dirname, 'Survion-Fight.apk'), path.join(PUBLIC_DIR, 'Survion-Fight.apk')];
  for (const f of candidates) { try { if (fs.existsSync(f) && fs.statSync(f).size > 10000) return f; } catch (e) {} }
  return null;
}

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
  return { username: u.username, displayName: u.displayName, profile: u.profile || {}, createdAt: u.createdAt, banned: !!u.banned };
}
// ---------- owner admin (website /admin, direct sa game accounts) ----------
const BANNED_MSG = '🚫 Banned ang account mo ng owner. Hindi ka makaka-login o makaka-online. Kung tingin mo mali ito, message mo ang owner.';
function mailOf(u) { if (!Array.isArray(u.mailbox)) u.mailbox = []; return u.mailbox; }
function pushMail(u, entry) {
  entry.id = crypto.randomBytes(8).toString('hex');
  entry.at = Date.now();
  const box = mailOf(u);
  box.push(entry);
  if (box.length > 50) u.mailbox = box.slice(-50);
  return entry;
}
function accountSummary(u) { // NEVER salt/hash/token dito
  const pr = u.profile || {};
  return {
    username: u.username, displayName: u.displayName || (pr.displayName || ''),
    rankTier: pr.rankTier || '', points: pr.points || 0, level: pr.level || 0,
    wins: pr.wins || 0, losses: pr.losses || 0, kills: pr.kills || 0,
    coins: pr.coins || 0, diamonds: pr.diamonds || 0,
    createdAt: u.createdAt || 0, lastLoginAt: u.lastLoginAt || 0,
    banned: !!u.banned, banReason: u.banReason || '', mailPending: mailOf(u).length
  };
}
const adminFailHits = new Map(); // ip -> [timestamps] failed admin auth lang
function adminGuard(req, res) {
  if (!ADMIN_KEY) { sendJson(res, 503, { ok: false, error: 'ADMIN_KEY hindi pa naka-set. Sa Render: Environment → Add ADMIN_KEY (sarili mong secret key) → Save → Manual Deploy.' }); return false; }
  const ip = String(req.socket.remoteAddress || '?');
  const now = Date.now();
  const fails = (adminFailHits.get(ip) || []).filter(ts => now - ts < 10 * 60 * 1000);
  if (fails.length >= 20) { sendJson(res, 429, { ok: false, error: 'Masyadong maraming maling Owner Key. Hintay 10 minutes.' }); return false; }
  const given = crypto.createHash('sha256').update(String(req.headers['x-admin-key'] || '')).digest();
  const real = crypto.createHash('sha256').update(ADMIN_KEY).digest();
  if (!crypto.timingSafeEqual(given, real)) {
    fails.push(now); adminFailHits.set(ip, fails);
    if (adminFailHits.size > 5000) adminFailHits.clear();
    sendJson(res, 401, { ok: false, error: 'Mali ang Owner Key.' });
    return false;
  }
  return true;
}
function findAccount(username) {
  return accounts.users[cleanStr(username, 20).toLowerCase()] || null;
}

// ---------- GCash manual top-up (owner approve) ----------
const TOPUP_FILE = path.join(__dirname, 'topup.json');
const TOPUP_PACKS = [
  { id: 'dia60', diamonds: 60, peso: 49 },
  { id: 'dia300', diamonds: 300, peso: 249 },
  { id: 'dia680', diamonds: 680, peso: 549 },
  { id: 'dia1280', diamonds: 1280, peso: 999 },
  { id: 'dia3280', diamonds: 3280, peso: 2499 },
  { id: 'dia6480', diamonds: 6480, peso: 4999 }
];
let topup = { orders: [], settings: { gcashNumber: '09095264369', gcashName: 'D\u2022\u2022\u2022J\u2022\u2022\u2022P\u2022\u2022\u2022' } };
try {
  const t = JSON.parse(fs.readFileSync(TOPUP_FILE, 'utf8'));
  if (t && typeof t === 'object') {
    topup.orders = Array.isArray(t.orders) ? t.orders : [];
    if (t.settings && typeof t.settings === 'object') {
      topup.settings.gcashNumber = cleanStr(t.settings.gcashNumber, 20) || topup.settings.gcashNumber;
      topup.settings.gcashName = cleanStr(t.settings.gcashName, 40) || topup.settings.gcashName;
    }
  }
} catch (e) {}
let topupSaveTimer = null;
function saveTopup() {
  clearTimeout(topupSaveTimer);
  topupSaveTimer = setTimeout(() => {
    try { fs.writeFileSync(TOPUP_FILE + '.tmp', JSON.stringify(topup)); fs.renameSync(TOPUP_FILE + '.tmp', TOPUP_FILE); }
    catch (e) { console.error('topup save failed', e.message); }
  }, 150);
}
function normRef(v) { return String(v == null ? '' : v).toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 24); }
function orderView(o) {
  return { id: o.id, username: o.username, packId: o.packId, diamonds: o.diamonds, peso: o.peso,
    reference: o.reference, sender: o.sender || '', status: o.status, reason: o.reason || '',
    createdAt: o.createdAt, decidedAt: o.decidedAt || 0 };
}
function pendingOrders() { return topup.orders.filter(o => o.status === 'pending'); }

const ADMIN_PAGE = `<!DOCTYPE html><html lang="tl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SURVION FIGHT — OWNER</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(1000px 600px at 50% -10%,#3b1d7a,#0b0620 65%);color:#fff;font-family:system-ui,Segoe UI,Roboto,sans-serif;padding:16px}
.wrap{width:100%;max-width:860px;margin:0 auto}
h1{margin:6px 0 2px;font-size:30px;letter-spacing:1px;font-style:italic;text-align:center}h1 span{color:#ff7a1a}
.sub{text-align:center;color:#bcd2ff;font-weight:800;margin-bottom:16px}
.card{background:rgba(16,12,44,.92);border:2px solid #ffb020;border-radius:18px;padding:18px;margin-bottom:14px;box-shadow:0 14px 40px rgba(0,0,0,.5)}
label{font-weight:900;color:#ffd24d;font-size:13px;letter-spacing:1px}
input{width:100%;padding:13px;border-radius:11px;border:2px solid #35508f;background:#0d0a2e;color:#fff;font-size:16px;margin:7px 0 12px}
button{border:0;border-radius:11px;padding:12px 16px;font-weight:900;font-size:15px;cursor:pointer;color:#14100a;background:linear-gradient(180deg,#ffd24d,#ff9a1a)}
button:active{transform:scale(.98)}button:disabled{opacity:.55}
.btnRow{display:flex;gap:9px;flex-wrap:wrap}.btnRow button{flex:1}
.ghost{background:#1d2a5e;color:#cfe0ff;border:1px solid #35508f}
.err{color:#ff8f8f;font-weight:800;min-height:20px;line-height:1.45}
.note{color:#9fb6e8;font-size:13px;line-height:1.55;font-weight:700}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:9px}
@media(max-width:560px){.grid{grid-template-columns:1fr 1fr}}
.stat{background:#171243;border:1px solid #35508f;border-radius:14px;padding:13px 6px;text-align:center}
.num{font-size:27px;font-weight:900;color:#ffd24d}.lbl{color:#9fb6e8;font-size:11px;font-weight:800;letter-spacing:1px}
h2{margin:2px 0 12px;font-size:19px;letter-spacing:1px}
.user{background:#120e38;border:1px solid #35508f;border-radius:14px;padding:13px;margin-bottom:10px}
.user .top{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center}
.uname{font-size:17px;font-weight:900}.dname{color:#bcd2ff;font-weight:700}
.badge{display:inline-block;border-radius:999px;padding:3px 10px;font-size:11px;font-weight:900;letter-spacing:.5px}
.ban{background:#4d1020;color:#ff7d7d;border:1px solid #ff4d6d}.okb{background:#123d22;color:#3dff7c;border:1px solid #3dff7c}
.meta{color:#c9d8ff;font-size:13.5px;line-height:1.65;font-weight:700;margin:7px 0 10px}
.acts{display:flex;gap:7px;flex-wrap:wrap}.acts button{flex:1;min-width:104px;padding:10px 6px;font-size:13.5px}
.bDia{background:linear-gradient(180deg,#8fe8ff,#2aa7ff);color:#06263d}
.bCoin{background:linear-gradient(180deg,#ffe98a,#ffb020)}
.bMail{background:linear-gradient(180deg,#c9a7ff,#8a4dff);color:#fff}
.bBan{background:linear-gradient(180deg,#ff8f8f,#e0334d);color:#fff}
.bUnban{background:linear-gradient(180deg,#8fffc0,#22b866);color:#06351a}
.lb{line-height:1.9;font-weight:800;color:#dbe7ff;font-size:14.5px}
.hidden{display:none}
#toast{position:fixed;left:50%;bottom:20px;transform:translateX(-50%);background:#0d2b16;color:#3dff7c;border:2px solid #3dff7c;border-radius:12px;padding:11px 18px;font-weight:900;opacity:0;pointer-events:none;transition:.25s;max-width:92vw;text-align:center;z-index:9}
#toast.show{opacity:1}
.foot{text-align:center;color:#7d8fc9;font-size:12px;padding-bottom:8px}
body::before{content:"";position:fixed;inset:0;background:radial-gradient(800px 460px at 50% -8%,rgba(255,154,26,.30),transparent 62%),radial-gradient(700px 460px at 95% 40%,rgba(42,167,255,.20),transparent 60%);pointer-events:none}
.card{border-color:#ffb020;background:linear-gradient(165deg,rgba(32,20,84,.96),rgba(12,8,40,.96))}
h1{font-size:clamp(30px,8vw,42px);text-shadow:0 5px 0 rgba(0,0,0,.35),0 14px 36px rgba(124,58,237,.6)}
.stat{background:linear-gradient(160deg,#241763,#120e38)}
.dlLink{display:block;text-align:center;text-decoration:none;color:#052e16;background:linear-gradient(180deg,#8fffc0,#22c55e);font-weight:900;border-radius:13px;padding:13px;margin-top:12px}
</style></head><body><div class="wrap">
<h1>SURVION <span>FIGHT</span></h1><div class="sub">👑 OWNER PANEL — direct sa game</div>

<div class="card" id="loginCard">
<label>🔑 OWNER KEY</label>
<input id="keyInp" type="password" placeholder="Type Owner Key mo" autocomplete="current-password">
<div class="err" id="loginErr"></div>
<button id="loginBtn" style="width:100%">👑 OPEN OWNER PANEL</button>
<div class="note" style="margin-top:11px">Owner Key = <b>ADMIN_KEY</b> na nilagay mo sa Render Environment. Hindi ito password ng game account mo. Huwag i-share kahit kanino — sino may key, kaya magbigay ng diamonds at mag-ban.</div>
</div>

<div id="dash" class="hidden">
<div class="card"><div class="grid">
<div class="stat"><div class="num" id="stOnline">–</div><div class="lbl">PLAYERS ONLINE</div></div>
<div class="stat"><div class="num" id="stQueued">–</div><div class="lbl">MATCHMAKING</div></div>
<div class="stat"><div class="num" id="stRooms">–</div><div class="lbl">OPEN ROOMS</div></div>
<div class="stat"><div class="num" id="stAccounts">–</div><div class="lbl">ACCOUNTS</div></div>
</div>
<div class="btnRow" style="margin-top:12px"><button class="ghost" id="refreshBtn">🔄 REFRESH</button><button class="ghost" id="logoutBtn">🚪 LOGOUT</button></div>
<div class="err" id="dashErr"></div></div>

<div class="card" style="border-color:#3dff7c"><h2>💸 GCASH TOP-UP ORDERS <span id="ordCount" style="color:#3dff7c"></span></h2>
<div class="note" style="margin-bottom:10px">Check muna sa GCash app mo na <b>totoong pumasok</b> ang exact amount + reference bago APPROVE. Approve = diamonds diretso sa account + mail sa game. Reject = mail na may reason.</div>
<div id="orders"></div></div>

<div class="card"><h2>📱 GCASH SETTINGS (kita ng players sa game)</h2>
<label>GCASH NUMBER</label><input id="gcNum" autocomplete="off" placeholder="09xxxxxxxxx">
<label>GCASH NAME (display)</label><input id="gcName" autocomplete="off" placeholder="D•••J•••P•••">
<button id="gcSave" style="width:100%">💾 SAVE GCASH SETTINGS</button>
<div class="note" style="margin-top:9px">Palit dito = palit agad sa game top-up screen, walang bagong APK.</div></div>

<div class="card"><h2>👥 ACCOUNTS <span id="accCount" style="color:#ffd24d"></span></h2>
<input id="searchInp" placeholder="🔎 Search username / display name" autocomplete="off">
<div id="users"></div>
<div class="note">Actions dito diretso sa game: 💎/🪙 dagdag agad sa account + mail popup pag open niya ng game. 📬 message lalabas sa game niya. 🚫 ban = hindi makaka-login/makaka-online. Passwords hindi kita dito — hashed sa server.</div>
</div>

<div class="card"><h2>🏆 LEADERBOARD TOP 10</h2><div class="lb" id="lb">–</div></div>
</div>
<a class="dlLink" href="/download">⬇️ DOWNLOAD APK v10.8</a><div class="foot">SURVION FIGHT OWNER • auto-refresh 5s • <a href="/" style="color:#ffd24d">server status</a></div>
</div><div id="toast"></div>
<script>
var KEY=sessionStorage.getItem('sf_owner_key')||'';
var USERS=[];
function $(id){return document.getElementById(id)}
function esc(t){return String(t==null?'':t).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}
function fmtDate(ts){if(!ts)return '—';var d=new Date(ts);return d.toLocaleDateString('en-PH',{month:'short',day:'numeric',year:'numeric'})+' '+d.toLocaleTimeString('en-PH',{hour:'numeric',minute:'2-digit'})}
function toast(t){var e=$('toast');e.textContent=t;e.classList.add('show');setTimeout(function(){e.classList.remove('show')},2600)}
function api(path,opts){
 opts=opts||{};opts.headers={'Content-Type':'application/json','x-admin-key':KEY};
 return fetch(path,opts).then(function(r){return r.json().catch(function(){return{}}).then(function(j){
  if(!r.ok||j.ok===false)throw new Error(j.error||('HTTP '+r.status));return j})});
}
function renderUsers(){
 var q=($('searchInp').value||'').toLowerCase();
 var list=USERS.filter(function(u){return !q||u.username.toLowerCase().indexOf(q)>=0||String(u.displayName||'').toLowerCase().indexOf(q)>=0});
 $('accCount').textContent='('+USERS.length+')';
 if(!list.length){$('users').innerHTML='<div class="note">Walang account'+(q?' na match sa search':' pa')+'.</div>';return}
 $('users').innerHTML=list.map(function(u){
  var badge=u.banned?'<span class="badge ban">🚫 BANNED</span>':'<span class="badge okb">✅ ACTIVE</span>';
  var mail=u.mailPending?' • 📬 '+u.mailPending+' mail pending':'';
  return '<div class="user"><div class="top"><div><span class="uname">'+esc(u.username)+'</span> <span class="dname">('+esc(u.displayName||'')+')</span></div>'+badge+'</div>'
  +'<div class="meta">🏆 '+esc(u.rankTier||'Unranked')+' • '+(u.points||0).toLocaleString()+' pts • Lv '+(u.level||0)+' • W '+(u.wins||0)+' / L '+(u.losses||0)+'<br>'
  +'💎 '+(u.diamonds||0).toLocaleString()+' • 🪙 '+(u.coins||0).toLocaleString()+mail+'<br>'
  +'📅 Created: '+fmtDate(u.createdAt)+'<br>🕐 Last login: '+fmtDate(u.lastLoginAt)
  +(u.banned&&u.banReason?'<br>🚫 Reason: '+esc(u.banReason):'')+'</div>'
  +'<div class="acts">'
  +'<button class="bDia" data-act="dia" data-u="'+esc(u.username)+'">💎 +DIAMONDS</button>'
  +'<button class="bCoin" data-act="coin" data-u="'+esc(u.username)+'">🪙 +COINS</button>'
  +'<button class="bMail" data-act="mail" data-u="'+esc(u.username)+'">📬 MESSAGE</button>'
  +(u.banned
    ?'<button class="bUnban" data-act="unban" data-u="'+esc(u.username)+'">✅ UNBAN</button>'
    :'<button class="bBan" data-act="ban" data-u="'+esc(u.username)+'">🚫 BAN</button>')
  +'</div></div>'}).join('');
 var btns=document.querySelectorAll('#users button[data-act]');
 for(var i=0;i<btns.length;i++)btns[i].onclick=function(){act(this.getAttribute('data-act'),this.getAttribute('data-u'))};
}
function load(){
 return api('/admin/api/overview').then(function(d){
  $('stOnline').textContent=d.online;$('stQueued').textContent=d.queued;
  $('stRooms').textContent=d.rooms;$('stAccounts').textContent=d.accounts;
  USERS=d.users||[];renderUsers();renderOrders(d.orders||[]);
  if(d.topupSettings&&document.activeElement.id!=='gcNum'&&document.activeElement.id!=='gcName'){$('gcNum').value=d.topupSettings.gcashNumber||'';$('gcName').value=d.topupSettings.gcashName||''}
  $('lb').innerHTML=(d.leaderboard&&d.leaderboard.length)
   ?d.leaderboard.map(function(e,i){return (i+1)+'. '+esc(e.name)+' — '+(e.points||0).toLocaleString()+' pts • W '+(e.wins||0)}).join('<br>')
   :'Wala pang leaderboard entries.';
  $('dashErr').textContent='';
 }).catch(function(e){
  if(/Owner Key|ADMIN_KEY/.test(e.message)){logout();$('loginErr').textContent='❌ '+e.message}
  else $('dashErr').textContent='❌ '+e.message;
 });
}
function act(kind,username){
 if(kind==='dia'||kind==='coin'){
  var label=kind==='dia'?'💎 Ilang diamonds kay ':'🪙 Ilang coins kay ';
  var v=prompt(label+username+'?','1000');if(v===null)return;
  var amt=Math.floor(Number(v));
  if(!amt||amt<0){alert('Maglagay ng tamang amount (positive number).');return}
  var body={username:username};body[kind==='dia'?'diamonds':'coins']=amt;
  api('/admin/api/grant',{method:'POST',body:JSON.stringify(body)})
   .then(function(){toast('✅ '+(kind==='dia'?'💎 +':'🪙 +')+amt.toLocaleString()+' kay '+username);load()})
   .catch(function(e){alert('❌ '+e.message)});
 }else if(kind==='mail'){
  var text=prompt('📬 Message kay '+username+' (lalabas sa game niya):','');
  if(text===null)return;text=text.trim();if(!text)return;
  api('/admin/api/mail',{method:'POST',body:JSON.stringify({username:username,text:text})})
   .then(function(){toast('📬 Message sent kay '+username);load()})
   .catch(function(e){alert('❌ '+e.message)});
 }else if(kind==='ban'){
  if(!confirm('🚫 I-ban si '+username+'? Hindi siya makaka-login o makaka-online.'))return;
  var reason=prompt('Reason (optional):','')||'';
  api('/admin/api/ban',{method:'POST',body:JSON.stringify({username:username,banned:true,reason:reason})})
   .then(function(){toast('🚫 Banned: '+username);load()})
   .catch(function(e){alert('❌ '+e.message)});
 }else if(kind==='unban'){
  if(!confirm('✅ I-unban si '+username+'?'))return;
  api('/admin/api/ban',{method:'POST',body:JSON.stringify({username:username,banned:false})})
   .then(function(){toast('✅ Unbanned: '+username);load()})
   .catch(function(e){alert('❌ '+e.message)});
 }
}
function renderOrders(list){
 var pend=list.filter(function(o){return o.status==='pending'}).length;
 $('ordCount').textContent=pend?('('+pend+' PENDING ⏳)'):'';
 if(!list.length){$('orders').innerHTML='<div class="note">Wala pang top-up orders.</div>';return}
 $('orders').innerHTML=list.slice(0,50).map(function(o){
  var badge=o.status==='pending'?'<span class="badge" style="background:#4d3a10;color:#ffd24d;border:1px solid #ffd24d">⏳ PENDING</span>'
   :o.status==='approved'?'<span class="badge okb">✅ APPROVED</span>':'<span class="badge ban">❌ REJECTED</span>';
  var acts=o.status==='pending'
   ?'<div class="acts"><button class="bUnban" data-ord="approve" data-id="'+esc(o.id)+'">✅ APPROVE +💎'+(o.diamonds||0).toLocaleString()+'</button>'
    +'<button class="bBan" data-ord="reject" data-id="'+esc(o.id)+'">❌ REJECT</button></div>':'';
  return '<div class="user"><div class="top"><div><span class="uname">'+esc(o.username)+'</span> <span class="dname">💎 '+(o.diamonds||0).toLocaleString()+' = ₱'+(o.peso||0).toLocaleString()+'</span></div>'+badge+'</div>'
  +'<div class="meta">🧾 Ref: <b>'+esc(o.reference)+'</b>'+(o.sender?'<br>👤 Sender: '+esc(o.sender):'')
  +'<br>🕐 '+fmtDate(o.createdAt)+(o.reason?'<br>❌ Reason: '+esc(o.reason):'')+'</div>'+acts+'</div>'}).join('');
 var btns=document.querySelectorAll('#orders button[data-ord]');
 for(var i=0;i<btns.length;i++)btns[i].onclick=function(){ordAct(this.getAttribute('data-ord'),this.getAttribute('data-id'))};
}
function ordAct(kind,id){
 if(kind==='approve'){
  if(!confirm('✅ Approve order? Sigurado kang pumasok ang bayad sa GCash mo?'))return;
  api('/admin/api/topup/approve',{method:'POST',body:JSON.stringify({id:id})})
   .then(function(){toast('✅ Approved! Diamonds sent.');load()}).catch(function(e){alert('❌ '+e.message)});
 }else{
  var reason=prompt('❌ Reject reason (makikita ng player sa game):','Hindi makita ang bayad / mali reference');
  if(reason===null)return;
  api('/admin/api/topup/reject',{method:'POST',body:JSON.stringify({id:id,reason:reason})})
   .then(function(){toast('❌ Order rejected.');load()}).catch(function(e){alert('❌ '+e.message)});
 }
}
$('gcSave').onclick=function(){
 api('/admin/api/topup/settings',{method:'POST',body:JSON.stringify({gcashNumber:$('gcNum').value,gcashName:$('gcName').value})})
  .then(function(){toast('💾 GCash settings saved!');load()}).catch(function(e){alert('❌ '+e.message)});
};
function showDash(){$('loginCard').classList.add('hidden');$('dash').classList.remove('hidden')}
function logout(){KEY='';sessionStorage.removeItem('sf_owner_key');
 $('dash').classList.add('hidden');$('loginCard').classList.remove('hidden')}
$('loginBtn').onclick=function(){
 KEY=$('keyInp').value.trim();
 if(!KEY){$('loginErr').textContent='❌ Type muna Owner Key.';return}
 $('loginBtn').disabled=true;$('loginErr').textContent='⏳ Checking... (free server minsan mabagal magising)';
 api('/admin/api/overview').then(function(){
  sessionStorage.setItem('sf_owner_key',KEY);$('keyInp').value='';
  $('loginErr').textContent='';showDash();load();toast('👑 Welcome, Owner!');
 }).catch(function(e){$('loginErr').textContent='❌ '+e.message;KEY=''})
 .then(function(){$('loginBtn').disabled=false});
};
$('keyInp').addEventListener('keydown',function(e){if(e.key==='Enter')$('loginBtn').click()});
$('refreshBtn').onclick=load;
$('logoutBtn').onclick=logout;
$('searchInp').addEventListener('input',renderUsers);
if(KEY){showDash();load()}
setInterval(function(){if(KEY&&!$('dash').classList.contains('hidden'))load()},5000);
</script></body></html>
`;

const LANDING_PAGE = `<!DOCTYPE html><html lang="tl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SURVION FIGHT — Download APK</title>
<meta name="description" content="SURVION FIGHT: 17 heroes, online matchmaking, MOBA 5V5, room code. Download APK.">
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;color:#fff;font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#07041a;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;background:radial-gradient(900px 520px at 50% -8%,rgba(124,58,237,.55),transparent 65%),radial-gradient(700px 420px at 90% 30%,rgba(255,122,26,.28),transparent 60%),radial-gradient(700px 500px at 5% 85%,rgba(42,167,255,.22),transparent 60%),linear-gradient(180deg,#12083a,#07041a 70%);z-index:-2}
body::after{content:"";position:fixed;inset:0;background:repeating-linear-gradient(115deg,transparent 0 46px,rgba(255,255,255,.025) 46px 47px);z-index:-1}
.wrap{width:100%;max-width:880px;margin:0 auto;padding:18px 16px 34px}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px}
.logo{font-weight:900;font-style:italic;letter-spacing:1px}.logo span{color:#ff7a1a}
.owner{color:#ffd24d;text-decoration:none;font-weight:900;font-size:13px;border:1px solid rgba(255,210,77,.55);padding:8px 12px;border-radius:999px;background:rgba(0,0,0,.3)}
.hero{text-align:center;padding:34px 6px 8px}
.crown{width:92px;height:92px;margin:0 auto 8px;filter:drop-shadow(0 12px 26px rgba(255,154,26,.45))}
h1{margin:0;font-size:clamp(42px,11vw,76px);line-height:.95;font-style:italic;letter-spacing:1px;text-shadow:0 6px 0 rgba(0,0,0,.35),0 18px 44px rgba(124,58,237,.65)}
h1 span{background:linear-gradient(180deg,#ffe98a,#ff7a1a);-webkit-background-clip:text;background-clip:text;color:transparent}
.tag{color:#cfe0ff;font-weight:800;font-size:clamp(15px,4vw,19px);margin:14px auto 18px;max-width:560px;line-height:1.5}
.live{display:inline-flex;gap:8px;align-items:center;background:rgba(18,61,34,.85);color:#3dff7c;border:1px solid #3dff7c;border-radius:999px;padding:8px 16px;font-weight:900;letter-spacing:1px;font-size:13px}
.dot{width:10px;height:10px;border-radius:50%;background:#3dff7c;box-shadow:0 0 14px #3dff7c;animation:pulse 1.4s infinite}
@keyframes pulse{50%{opacity:.35}}
.pills{display:grid;grid-template-columns:repeat(4,1fr);gap:9px;margin:20px 0}
@media(max-width:560px){.pills{grid-template-columns:1fr 1fr}}
.pill{background:rgba(18,13,52,.82);border:1px solid #3d2a8f;border-radius:16px;padding:14px 6px;text-align:center;box-shadow:inset 0 1px 0 rgba(255,255,255,.08)}
.num{font-size:28px;font-weight:900;color:#ffd24d}.lbl{color:#9fb6e8;font-size:11px;font-weight:900;letter-spacing:1px;margin-top:2px}
.dl{display:block;text-align:center;text-decoration:none;color:#1a1002;background:linear-gradient(180deg,#8fffc0,#22c55e 55%,#15803d);border-radius:20px;padding:20px 14px;font-size:clamp(21px,6vw,28px);font-weight:900;letter-spacing:.5px;box-shadow:0 16px 38px rgba(34,197,94,.4),inset 0 2px 0 rgba(255,255,255,.65);border:2px solid #bbf7d0}
.dl:active{transform:scale(.985)}
.dl small{display:block;font-size:13px;font-weight:900;color:#052e16;margin-top:5px;letter-spacing:0}
.card{background:rgba(14,10,42,.88);border:1px solid #3d2a8f;border-radius:20px;padding:18px;margin-top:16px;box-shadow:0 16px 42px rgba(0,0,0,.45)}
.card h2{margin:0 0 13px;font-size:19px;letter-spacing:1px}
.feat{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:560px){.feat{grid-template-columns:1fr}}
.f{background:linear-gradient(160deg,rgba(59,29,122,.75),rgba(13,10,46,.9));border:1px solid #4c35a8;border-radius:15px;padding:14px}
.f b{font-size:16px}.f p{margin:5px 0 0;color:#bcd2ff;font-size:13.5px;line-height:1.5;font-weight:650}
.steps{margin:0;padding-left:22px;color:#dbe7ff;line-height:1.85;font-weight:700;font-size:15px}
.note{color:#9fb6e8;font-size:13px;line-height:1.6;font-weight:700;margin-top:10px}
.foot{text-align:center;color:#7d8fc9;font-size:12px;margin-top:20px;line-height:1.7}
</style></head><body><div class="wrap">
<div class="top"><div class="logo">SURVION <span>FIGHT</span></div><a class="owner" href="/admin">👑 OWNER LOGIN</a></div>
<div class="hero">
<svg class="crown" viewBox="0 0 100 100" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffe98a"/><stop offset=".55" stop-color="#ffb020"/><stop offset="1" stop-color="#ff7a1a"/></linearGradient></defs><path d="M12 72 L18 34 L38 52 L50 24 L62 52 L82 34 L88 72 Z" fill="url(#g)" stroke="#7c2d12" stroke-width="3" stroke-linejoin="round"/><rect x="14" y="72" width="72" height="11" rx="4" fill="url(#g)" stroke="#7c2d12" stroke-width="3"/><circle cx="50" cy="58" r="7" fill="#e0334d" stroke="#fff" stroke-width="2"/><circle cx="30" cy="63" r="4.5" fill="#2aa7ff"/><circle cx="70" cy="63" r="4.5" fill="#8a4dff"/></svg>
<h1>SURVION<br><span>FIGHT</span></h1>
<div class="tag">🥊 17 heroes. Real-player online matchmaking. MOBA 5V5. Room code pang-kaibigan. Laban na!</div>
<div class="live"><span class="dot"></span> SERVER ONLINE</div>
<div class="pills">
<div class="pill"><div class="num" id="online">–</div><div class="lbl">PLAYERS ONLINE</div></div>
<div class="pill"><div class="num" id="queued">–</div><div class="lbl">MATCHMAKING</div></div>
<div class="pill"><div class="num" id="rooms">–</div><div class="lbl">OPEN ROOMS</div></div>
<div class="pill"><div class="num" id="accounts">–</div><div class="lbl">ACCOUNTS</div></div>
</div>
<a class="dl" href="/download">⬇️ DOWNLOAD APK<small>Version __VER__ • __SIZE__ • Android • libre, walang bayad</small></a>
<div class="note">Install over old version kung meron na — wag uninstall, wag clear data, para hindi mawala save mo.</div>
</div>
<div class="card" id="prereg" style="border-color:#ffb020">
<h2>📝 PRE-REGISTRATION <span id="preCount" style="color:#ffd24d"></span></h2>
<div class="note" style="margin-top:0;margin-bottom:12px">Gawa na ng account dito — <b>same account</b> gagamitin mo sa game. Download APK, login, laro agad. 👑</div>
<div id="preForm">
<label style="font-weight:900;color:#ffd24d;font-size:13px;letter-spacing:1px">USERNAME</label>
<input id="preUser" autocomplete="username" placeholder="3-20 letters/numbers/underscore" style="width:100%;padding:13px;border-radius:11px;border:2px solid #35508f;background:#0d0a2e;color:#fff;font-size:16px;margin:7px 0 12px">
<label style="font-weight:900;color:#ffd24d;font-size:13px;letter-spacing:1px">DISPLAY NAME (optional)</label>
<input id="preName" autocomplete="nickname" placeholder="Name sa game (blank = username)" style="width:100%;padding:13px;border-radius:11px;border:2px solid #35508f;background:#0d0a2e;color:#fff;font-size:16px;margin:7px 0 12px">
<label style="font-weight:900;color:#ffd24d;font-size:13px;letter-spacing:1px">PASSWORD</label>
<input id="prePass" type="password" autocomplete="new-password" placeholder="Minimum 6 characters" style="width:100%;padding:13px;border-radius:11px;border:2px solid #35508f;background:#0d0a2e;color:#fff;font-size:16px;margin:7px 0 12px">
<label style="font-weight:900;color:#ffd24d;font-size:13px;letter-spacing:1px">CONFIRM PASSWORD</label>
<input id="prePass2" type="password" autocomplete="new-password" placeholder="Type ulit password" style="width:100%;padding:13px;border-radius:11px;border:2px solid #35508f;background:#0d0a2e;color:#fff;font-size:16px;margin:7px 0 12px">
<div id="preErr" style="color:#ff8f8f;font-weight:800;min-height:20px;line-height:1.45"></div>
<button id="preBtn" style="width:100%;border:0;border-radius:13px;padding:15px;font-weight:900;font-size:17px;cursor:pointer;color:#1a1002;background:linear-gradient(180deg,#ffd24d,#ff9a1a)">👑 CREATE ACCOUNT</button>
<div class="note">May account na? <a href="#" id="preLoginLink" style="color:#ffd24d;font-weight:900">Check login dito</a> — o diretso login sa game.</div>
</div>
<div id="preDone" style="display:none;text-align:center">
<div style="font-size:52px">🎉</div>
<div id="preDoneTxt" style="font-weight:900;font-size:18px;line-height:1.6"></div>
<a class="dl" href="/download" style="margin-top:14px">⬇️ DOWNLOAD APK<small>Tapos login gamit account mo sa game</small></a>
</div>
</div>
<div class="card"><h2>🔥 ANO MERON SA GAME</h2><div class="feat">
<div class="f"><b>⚔️ 17 Heroes</b><p>Bawat hero may sariling skills, passive at awakening. Piliin ang style mo.</p></div>
<div class="f"><b>🌐 Online Matchmaking</b><p>Real players lang pag online — walang bot fill. Account + progress saved sa server.</p></div>
<div class="f"><b>🐲 MOBA 5V5</b><p>3 lanes, towers, jungle, shop at visible ultimates. ML-style, original heroes.</p></div>
<div class="f"><b>🔑 Room Code</b><p>CREATE ROOM, bigay 6-letter code sa kaibigan, JOIN ROOM — laro agad.</p></div>
<div class="f"><b>🏆 Rank + Leaderboard</b><p>Bronze hanggang Grandmaster, realistic rank emblems, season leaderboard.</p></div>
<div class="f"><b>🎽 Skins + Lucky Draw</b><p>Skins, gear, clan, match history at customize HUD pang-mobile.</p></div>
</div></div>
<div class="card"><h2>📲 PAANO MAG-INSTALL</h2>
<ol class="steps">
<li>Pindutin <b>DOWNLOAD APK</b> sa taas.</li>
<li>Open ang na-download na <b>Survion-Fight.apk</b>.</li>
<li>Kung may warning, pindutin <b>Install anyway / Allow</b> (normal yan sa APK galing browser).</li>
<li>Open game → <b>CREATE ACCOUNT / LOG IN</b> → <b>🌐 ONLINE PLAY</b>.</li>
</ol>
<div class="note">Free server ito kaya minsan mabagal magising ang online (hanggang ~1 minute). Hintay lang, wag paulit-ulit pindutin.</div>
</div>
<div class="foot">SURVION FIGHT v__VER__ • Season __SEASON__ • original game, original assets<br><a href="/admin" style="color:#ffd24d;font-weight:900">👑 Owner Panel</a> • <a href="/health" style="color:#9fb6e8">server status</a></div>
</div>
<script>
var preMode='register';
function preErr(t){document.getElementById('preErr').textContent=t}
document.getElementById('preLoginLink').onclick=function(e){e.preventDefault();
 preMode=preMode==='register'?'login':'register';
 document.getElementById('preBtn').textContent=preMode==='register'?'👑 CREATE ACCOUNT':'🔑 CHECK LOGIN';
 document.getElementById('prePass2').style.display=preMode==='register'?'':'none';
 this.textContent=preMode==='register'?'Check login dito':'Gawa ng bagong account';
 preErr('')};
document.getElementById('preBtn').onclick=function(){
 var u=document.getElementById('preUser').value.trim();
 var dn=document.getElementById('preName').value.trim();
 var pw=document.getElementById('prePass').value;
 var pw2=document.getElementById('prePass2').value;
 if(!/^[A-Za-z0-9_]{3,20}$/.test(u)){preErr('❌ Username: 3-20 letters/numbers/underscore lang.');return}
 if(pw.length<6){preErr('❌ Password minimum 6 characters.');return}
 if(preMode==='register'&&pw!==pw2){preErr('❌ Hindi magkapareho password at confirm.');return}
 var btn=this;btn.disabled=true;preErr('⏳ Sandali... (free server minsan mabagal magising)');
 var path=preMode==='register'?'/auth/register':'/auth/login';
 var body={username:u,password:pw};if(preMode==='register'&&dn)body.displayName=dn;
 fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
 .then(function(r){return r.json().catch(function(){return{}}).then(function(j){return{ok:r.ok,j:j}})})
 .then(function(x){
  btn.disabled=false;
  if(!x.ok||x.j.ok===false){preErr('❌ '+(x.j.error||'May error. Try ulit.'));return}
  document.getElementById('prePass').value='';document.getElementById('prePass2').value='';
  document.getElementById('preForm').style.display='none';
  var d=document.getElementById('preDone');d.style.display='';
  document.getElementById('preDoneTxt').innerHTML=preMode==='register'
   ?'✅ Account ready, <span style="color:#ffd24d">'+u.replace(/</g,'&lt;')+'</span>!<br>Download APK tapos LOGIN sa game gamit username + password mo.'
   :'✅ Tama login mo, <span style="color:#ffd24d">'+u.replace(/</g,'&lt;')+'</span>!<br>Download APK tapos login sa game.';
  upd();
 }).catch(function(){btn.disabled=false;preErr('❌ Hindi ma-connect sa server. Hintay ~1 minute tapos try ulit.')});
};
function upd(){fetch('/health').then(function(r){return r.json()}).then(function(d){['online','queued','rooms','accounts'].forEach(function(k){document.getElementById(k).textContent=d[k]});var pc=document.getElementById('preCount');if(pc)pc.textContent='• '+(d.accounts||0)+' accounts na!'}).catch(function(){})}upd();setInterval(upd,5000)</script>
</body></html>`;

const APK_MISSING_PAGE = `<!DOCTYPE html><html lang="tl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SURVION FIGHT — APK uploading pa</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(900px 520px at 50% -8%,#3b1d7a,#07041a 68%);color:#fff;font-family:system-ui,Segoe UI,Roboto,sans-serif;padding:20px}.card{width:100%;max-width:460px;background:rgba(14,10,42,.92);border:2px solid #ffb020;border-radius:22px;padding:30px 24px;text-align:center}h1{margin:0 0 8px;font-style:italic}h1 span{color:#ff7a1a}p{color:#cfe0ff;line-height:1.65;font-weight:700}a{display:inline-block;margin-top:14px;background:linear-gradient(180deg,#ffd24d,#ff9a1a);color:#1a1002;text-decoration:none;font-weight:900;padding:13px 22px;border-radius:13px}</style></head><body><div class="card"><div style="font-size:52px">📦</div><h1>SURVION <span>FIGHT</span></h1><p>APK uploading pa. Balik ka maya-maya, dito rin ang download pag ready na. 👑</p><a href="/">⬅️ BALIK SA WEBSITE</a></div></body></html>`;

function serveApk(req, res) {
  const f = findApk();
  if (!f) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(APK_MISSING_PAGE); }
  const size = fs.statSync(f).size;
  res.writeHead(200, {
    'Content-Type': 'application/vnd.android.package-archive',
    'Content-Length': size,
    'Content-Disposition': 'attachment; filename="Survion-Fight.apk"',
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-cache'
  });
  if (req.method === 'HEAD') return res.end();
  return fs.createReadStream(f).pipe(res);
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
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,x-admin-token,x-admin-key,Authorization' });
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
      profile.diamonds = 0; // server-authoritative: offline/local diamonds hindi madadala online
      if (!profile.displayName || profile.displayName === 'PLAYER') profile.displayName = displayName;
      accounts.users[lower] = {
        username, displayName, salt, hash: hashPassword(password, salt),
        profile, createdAt: Date.now(), updatedAt: Date.now(), lastLoginAt: Date.now(),
        banned: false, mailbox: []
      };
      const token = newSession(lower);
      saveAccounts();
      console.log('account registered:', username);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(accounts.users[lower]), mail: [] });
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
      if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
      u.lastLoginAt = Date.now(); saveAccounts();
      const token = newSession(lower);
      console.log('account login:', u.username);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(u), mail: mailOf(u) });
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
    if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
    return sendJson(res, 200, { ok: true, account: publicAccount(u), mail: mailOf(u) });
  }
  if (url.pathname === '/profile/ack' && req.method === 'POST') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Hindi naka-login o expired na session. Login ulit.' });
    if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
    return readBody(req, body => {
      const ids = body && Array.isArray(body.ids) ? body.ids.map(String) : null;
      u.mailbox = ids ? mailOf(u).filter(m => !ids.includes(String(m.id))) : [];
      saveAccounts();
      return sendJson(res, 200, { ok: true, mail: u.mailbox });
    }, 8192);
  }
  if (url.pathname === '/profile' && req.method === 'POST') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Hindi naka-login o expired na session. Login ulit.' });
    if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
    return readBody(req, body => {
      if (!body || !body.profile) return sendJson(res, 400, { ok: false, error: 'profile required' });
      const incoming = sanitizeProfile(body.profile);
      // SERVER-AUTHORITATIVE DIAMONDS: client sync NEVER increases server diamonds
      // (offline/local/test-claim balance hindi madadala online). Increase lang via
      // owner grant + approved GCash top-up. Decrease = spend delta, deduct server-side.
      const curDia = (u.profile && u.profile.diamonds) || 0;
      if (mailOf(u).some(m => m.kind === 'grant')) {
        const cur = u.profile || {};
        incoming.coins = Math.max(incoming.coins || 0, cur.coins || 0);
        incoming.diamonds = curDia; // may bagong grant: huwag kainin ng lumang sync
      } else {
        incoming.diamonds = Math.min(incoming.diamonds || 0, curDia);
      }
      u.profile = incoming;
      if (u.profile.displayName) u.displayName = u.profile.displayName;
      u.updatedAt = Date.now();
      saveAccounts();
      return sendJson(res, 200, { ok: true, account: publicAccount(u), mail: mailOf(u) });
    }, 32768);
  }
  if (url.pathname === '/profile/spend-diamonds' && req.method === 'POST') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Hindi naka-login.' });
    if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
    return readBody(req, body => {
      const amt = Math.floor(+(body && body.amount)) || 0;
      if (amt <= 0 || amt > 1000000) return sendJson(res, 400, { ok: false, error: 'Invalid amount.' });
      if (!u.profile || typeof u.profile !== 'object') u.profile = {};
      const bal = u.profile.diamonds || 0;
      if (bal < amt) return sendJson(res, 400, { ok: false, error: 'Kulang diamonds! Balance: ' + bal, diamonds: bal });
      u.profile.diamonds = bal - amt;
      u.updatedAt = Date.now(); saveAccounts();
      console.log('spend diamonds:', u.username, amt, cleanStr(body.reason, 40));
      return sendJson(res, 200, { ok: true, diamonds: u.profile.diamonds, account: publicAccount(u) });
    }, 4096);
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

  // ---------- OWNER WEBSITE + ADMIN API ----------
  if (url.pathname === '/admin' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(ADMIN_PAGE);
  }
  if (url.pathname === '/admin/api/overview' && req.method === 'GET') {
    if (!adminGuard(req, res)) return;
    return sendJson(res, 200, { ok: true, online: clients.size, queued: queue.length, rooms: rooms.size,
      accounts: Object.keys(accounts.users).length, season: SEASON,
      leaderboard: entries().slice(0, 10),
      orders: topup.orders.slice().sort((a, b) => (a.status === 'pending' ? 0 : 1) - (b.status === 'pending' ? 0 : 1) || b.createdAt - a.createdAt).slice(0, 100).map(orderView),
      pendingOrders: pendingOrders().length, topupSettings: topup.settings,
      users: Object.values(accounts.users).map(accountSummary).sort((a, b) => b.createdAt - a.createdAt) });
  }
  if (url.pathname === '/admin/api/accounts' && req.method === 'GET') {
    if (!adminGuard(req, res)) return;
    return sendJson(res, 200, { ok: true, users: Object.values(accounts.users).map(accountSummary).sort((a, b) => b.createdAt - a.createdAt) });
  }
  if (url.pathname === '/admin/api/grant' && req.method === 'POST') {
    if (!adminGuard(req, res)) return;
    return readBody(req, body => {
      const u = body && findAccount(body.username);
      if (!u) return sendJson(res, 404, { ok: false, error: 'Account hindi mahanap.' });
      const dia = Math.max(-1000000, Math.min(1000000, Math.floor(+body.diamonds) || 0));
      const coi = Math.max(-10000000, Math.min(10000000, Math.floor(+body.coins) || 0));
      if (!dia && !coi) return sendJson(res, 400, { ok: false, error: 'Maglagay ng amount.' });
      if (!u.profile || typeof u.profile !== 'object') u.profile = {};
      u.profile.diamonds = Math.max(0, Math.min(10000000, (u.profile.diamonds || 0) + dia));
      u.profile.coins = Math.max(0, Math.min(100000000, (u.profile.coins || 0) + coi));
      const parts = [];
      if (dia) parts.push((dia > 0 ? '+' : '') + dia.toLocaleString('en-US') + ' 💎 diamonds');
      if (coi) parts.push((coi > 0 ? '+' : '') + coi.toLocaleString('en-US') + ' 🪙 coins');
      pushMail(u, { kind: 'grant', diamonds: dia, coins: coi, text: 'Owner gift: ' + parts.join(' at ') + ' — diretso na sa account mo!' });
      u.updatedAt = Date.now(); saveAccounts();
      console.log('admin grant:', u.username, dia, coi);
      return sendJson(res, 200, { ok: true, user: accountSummary(u) });
    }, 4096);
  }
  if (url.pathname === '/admin/api/ban' && req.method === 'POST') {
    if (!adminGuard(req, res)) return;
    return readBody(req, body => {
      const u = body && findAccount(body.username);
      if (!u) return sendJson(res, 404, { ok: false, error: 'Account hindi mahanap.' });
      u.banned = !!body.banned;
      u.bannedAt = u.banned ? Date.now() : 0;
      u.banReason = u.banned ? cleanStr(body.reason, 120) : '';
      u.updatedAt = Date.now(); saveAccounts();
      console.log('admin', u.banned ? 'ban:' : 'unban:', u.username);
      return sendJson(res, 200, { ok: true, user: accountSummary(u) });
    }, 4096);
  }
  if (url.pathname === '/admin/api/mail' && req.method === 'POST') {
    if (!adminGuard(req, res)) return;
    return readBody(req, body => {
      const u = body && findAccount(body.username);
      if (!u) return sendJson(res, 404, { ok: false, error: 'Account hindi mahanap.' });
      const text = cleanStr(body.text, 500);
      if (!text) return sendJson(res, 400, { ok: false, error: 'Walang message.' });
      pushMail(u, { kind: 'message', text });
      u.updatedAt = Date.now(); saveAccounts();
      console.log('admin mail ->', u.username);
      return sendJson(res, 200, { ok: true, user: accountSummary(u) });
    }, 4096);
  }

  // ---------- GCASH TOP-UP (player + owner approve) ----------
  if (url.pathname === '/topup/info' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, gcashNumber: topup.settings.gcashNumber, gcashName: topup.settings.gcashName, packs: TOPUP_PACKS });
  }
  if (url.pathname === '/topup/order' && req.method === 'POST') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Login muna sa online account bago mag-top-up.' });
    if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
    return readBody(req, body => {
      if (!body) return sendJson(res, 400, { ok: false, error: 'invalid body' });
      const pack = TOPUP_PACKS.find(p => p.id === String(body.packId || ''));
      if (!pack) return sendJson(res, 400, { ok: false, error: 'Invalid pack.' });
      const reference = normRef(body.reference);
      if (!/^[A-Z0-9]{8,24}$/.test(reference)) return sendJson(res, 400, { ok: false, error: 'GCash reference number: check receipt, 8+ characters dapat.' });
      const sender = cleanStr(body.sender, 60);
      const now = Date.now();
      const mine = topup.orders.filter(o => o.username.toLowerCase() === u.username.toLowerCase());
      if (mine.filter(o => o.status === 'pending').length >= 3)
        return sendJson(res, 429, { ok: false, error: 'May 3 pending orders ka na. Hintayin muna ma-approve/reject ng owner.' });
      if (mine.filter(o => now - o.createdAt < 60 * 60 * 1000).length >= 5)
        return sendJson(res, 429, { ok: false, error: 'Masyadong maraming order. Hintay 1 hour.' });
      const dup = topup.orders.find(o => o.reference === reference &&
        (o.status !== 'rejected' || o.username.toLowerCase() !== u.username.toLowerCase()));
      if (dup) return sendJson(res, 409, { ok: false, error: 'Reference number nagamit na. Check receipt mo — bawat bayad, sariling reference.' });
      const order = { id: crypto.randomBytes(8).toString('hex'), username: u.username, packId: pack.id,
        diamonds: pack.diamonds, peso: pack.peso, reference, sender, status: 'pending', reason: '', createdAt: now, decidedAt: 0 };
      topup.orders.push(order);
      if (topup.orders.length > 2000) topup.orders = topup.orders.slice(-2000);
      saveTopup();
      console.log('topup order:', u.username, pack.id, reference);
      return sendJson(res, 200, { ok: true, order: orderView(order) });
    }, 4096);
  }
  if (url.pathname === '/topup/orders' && req.method === 'GET') {
    const u = authUser(req);
    if (!u) return sendJson(res, 401, { ok: false, error: 'Hindi naka-login.' });
    if (u.banned) return sendJson(res, 403, { ok: false, banned: true, error: BANNED_MSG });
    const mine = topup.orders.filter(o => o.username.toLowerCase() === u.username.toLowerCase())
      .sort((a, b) => b.createdAt - a.createdAt).slice(0, 20).map(orderView);
    return sendJson(res, 200, { ok: true, orders: mine, gcashNumber: topup.settings.gcashNumber, gcashName: topup.settings.gcashName, packs: TOPUP_PACKS });
  }
  if (url.pathname === '/admin/api/topup/approve' && req.method === 'POST') {
    if (!adminGuard(req, res)) return;
    return readBody(req, body => {
      const o = body && topup.orders.find(x => x.id === String(body.id || ''));
      if (!o) return sendJson(res, 404, { ok: false, error: 'Order hindi mahanap.' });
      if (o.status !== 'pending') return sendJson(res, 409, { ok: false, error: 'Order ' + o.status + ' na.' });
      const u = findAccount(o.username);
      if (!u) return sendJson(res, 404, { ok: false, error: 'Account hindi mahanap.' });
      if (!u.profile || typeof u.profile !== 'object') u.profile = {};
      u.profile.diamonds = Math.max(0, Math.min(10000000, (u.profile.diamonds || 0) + o.diamonds));
      pushMail(u, { kind: 'grant', diamonds: o.diamonds, coins: 0,
        text: '✅ GCash top-up approved! +' + o.diamonds.toLocaleString('en-US') + ' 💎 diamonds (Ref ' + o.reference + '). Salamat sa support!' });
      o.status = 'approved'; o.decidedAt = Date.now();
      u.updatedAt = Date.now(); saveAccounts(); saveTopup();
      console.log('topup approved:', o.username, o.diamonds, o.reference);
      return sendJson(res, 200, { ok: true, order: orderView(o), user: accountSummary(u) });
    }, 4096);
  }
  if (url.pathname === '/admin/api/topup/reject' && req.method === 'POST') {
    if (!adminGuard(req, res)) return;
    return readBody(req, body => {
      const o = body && topup.orders.find(x => x.id === String(body.id || ''));
      if (!o) return sendJson(res, 404, { ok: false, error: 'Order hindi mahanap.' });
      if (o.status !== 'pending') return sendJson(res, 409, { ok: false, error: 'Order ' + o.status + ' na.' });
      o.status = 'rejected'; o.reason = cleanStr(body.reason, 200) || 'Hindi ma-verify ang bayad.'; o.decidedAt = Date.now();
      const u = findAccount(o.username);
      if (u) { pushMail(u, { kind: 'message', text: '❌ GCash top-up rejected (Ref ' + o.reference + '): ' + o.reason + ' Kung nagbayad ka talaga, message mo ang owner dala receipt.' }); u.updatedAt = Date.now(); saveAccounts(); }
      saveTopup();
      console.log('topup rejected:', o.username, o.reference);
      return sendJson(res, 200, { ok: true, order: orderView(o) });
    }, 4096);
  }
  if (url.pathname === '/admin/api/topup/settings' && req.method === 'POST') {
    if (!adminGuard(req, res)) return;
    return readBody(req, body => {
      const num = cleanStr(body && body.gcashNumber, 20).replace(/[^0-9+]/g, '');
      const name = cleanStr(body && body.gcashName, 40);
      if (!/^(09|\+639)\d{9}$/.test(num)) return sendJson(res, 400, { ok: false, error: 'GCash number: 09xxxxxxxxx format dapat.' });
      topup.settings = { gcashNumber: num, gcashName: name || 'SURVION FIGHT' };
      saveTopup();
      return sendJson(res, 200, { ok: true, topupSettings: topup.settings });
    }, 4096);
  }
  if (url.pathname === '/admin/reset-season' && req.method === 'POST') {
    if (!ADMIN_TOKEN || req.headers['x-admin-token'] !== ADMIN_TOKEN) return sendJson(res, 403, { ok: false, error: 'forbidden' });
    board = {}; saveBoard();
    return sendJson(res, 200, { ok: true, note: 'leaderboard cleared; taasan SEASON env at i-restart para bagong season' });
  }
  if (url.pathname === '/update.json') {
    const f = path.join(PUBLIC_DIR, 'update.json');
    if (fs.existsSync(f)) { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' }); return fs.createReadStream(f).pipe(res); }
    return sendJson(res, 200, { versionCode: APK_VERSION_CODE, versionName: APK_VERSION_NAME, apkUrl: '/Survion-Fight.apk', notes: 'SURVION FIGHT v' + APK_VERSION_NAME });
  }
  if (url.pathname === '/download' || url.pathname === '/Survion-Fight.apk') {
    return serveApk(req, res);
  }
  if (url.pathname === '/') {
    if ((req.headers.accept || '').includes('application/json')) return sendJson(res, 200, { ok: true, name: 'SURVION FIGHT VPS', endpoints: ['/health', '/admin', '/leaderboard', 'POST /leaderboard/submit', 'POST /auth/register', 'POST /auth/login', 'GET/POST /profile', '/update.json', '/Survion-Fight.apk', 'GET /topup/info', 'POST /topup/order', 'WS /ws'] });
    const html = LANDING_PAGE.split('__VER__').join(APK_VERSION_NAME).split('__SIZE__').join(APK_SIZE_LABEL).split('__SEASON__').join(String(SEASON));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-cache' });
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

function wsAccountBanned(m) {
  if (!m || !m.token) return false; // guest: walang account, hindi ma-ban dito
  const th = crypto.createHash('sha256').update(String(m.token).trim()).digest('hex');
  const sess = accounts.sessions[th];
  if (!sess || sess.exp < Date.now()) return false;
  const u = accounts.users[sess.u];
  return !!(u && u.banned);
}
function onMessage(client, text) {
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if ((m.t === 'queue' || m.t === 'createRoom' || m.t === 'joinRoom') && wsAccountBanned(m)) {
    wsSendObj(client, { t: 'banned', error: BANNED_MSG });
    return;
  }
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
  console.log('Health: /health  Owner: /admin' + (ADMIN_KEY ? '' : ' (ADMIN_KEY hindi pa naka-set!)') + '  Accounts: /auth/*  Leaderboard: /leaderboard  Update: /update.json  Matchmaking+rooms: WS /ws');
});
