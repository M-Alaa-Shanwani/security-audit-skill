#!/usr/bin/env node
// Asks a running copy of the application on THIS machine who gets in. Reading code shows a guard; this shows whether it works.
//   node live.js <project> --url http://localhost:5000 --test-db [--spec /swagger/v1/swagger.json] [--login /path [--client-id X | --login-json]]
// The user starts the application with a test database. Refused: any other machine, and settings that name a database on another server
// (--connection-overridden: the user confirmed that the running copy was started with a local connection instead).
// LIVE_TOKEN_A / LIVE_TOKEN_B (environment, never printed): tokens of two ordinary test customers.
// data/live-owned.tsv: one GET path per line that belongs to customer A, for example /api/app/order/<id>
// Sent: GET, and for writes only a body of the wrong type, which is refused before any code of the method runs. Never PUT, PATCH or DELETE.
// Result data/live.tsv:  Check  Request  Status  Note
'use strict';
const fs = require('fs'), path = require('path'), os = require('os');
const METHODS = require('./methods.js');
// the result belongs to one state of the code
const codeHash = root => METHODS.hash(METHODS.projectFiles(root).filter(f => /\.(cs|ts|js|py|php|java|go|rb|cshtml|liquid|csproj)$|(^|\/)appsettings[^/]*\.json$/.test(f) && fs.existsSync(path.join(root, f))).sort().map(f => f + '\n' + fs.readFileSync(path.join(root, f), 'utf8')).join('\n'));
const current = (root, data) => { try { return fs.existsSync(path.join(data, 'live.tsv')) && JSON.parse(fs.readFileSync(path.join(data, 'live.json'), 'utf8')).code === codeHash(root); } catch { return false; } };
module.exports = { current };
if (require.main !== module) return;

const argv = process.argv.slice(2), opt = n => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : ''; }, on = n => argv.includes(n), stop = (m, c) => { console.error(m); process.exit(c); };
const ROOT = path.resolve(argv[0] && !argv[0].startsWith('--') ? argv[0] : '.'), DATA = path.join(ROOT, 'security-reports', 'data');
let base; try { base = new URL(opt('--url')); } catch { stop('usage: node live.js <project> --url http://localhost:<port> --test-db', 64); }
if (!/^https?:$/.test(base.protocol) || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname) || base.username) stop('Refused: only an application on this machine (localhost) may be tested, never a live or shared server.', 64);
if (!on('--test-db')) stop('Ask the user first: does the running copy use a test database on this machine? Only after a yes, add --test-db.', 64);
const LOCAL = v => { const h = v.trim().replace(/^tcp:/i, '').replace(/\\+.*$/, '').split(/[,:]/)[0].toLowerCase(); return !h || ['.', '(local)', '(localdb)', 'localhost', '127.0.0.1', os.hostname().toLowerCase()].includes(h) || /^:?:1$|\.(db|sqlite3?)$/i.test(v.trim()); };
const away = METHODS.projectFiles(ROOT).filter(f => /(^|\/)(appsettings(\.Development|\.Local|\.secrets)?\.json|web\.config|\.env(\.development|\.local)?)$/i.test(f) && fs.existsSync(path.join(ROOT, f)) && [...fs.readFileSync(path.join(ROOT, f), 'utf8').matchAll(/\b(?:Server|Data Source|Host|Address)\s*=\s*([^;"'\r\n]+)(?=;)/gi)].some(m => !LOCAL(m[1])));
if (away.length && !on('--connection-overridden')) stop(`Refused: these settings name a database on another server: ${away.join(', ')}. The application must run with a connection to a test database on this machine (for example the environment variable ConnectionStrings__Default). If the user confirms that it does, add --connection-overridden.`, 2);

const sleep = ms => new Promise(r => setTimeout(r, ms)), A = process.env.LIVE_TOKEN_A, B = process.env.LIVE_TOKEN_B; let waits = 0;
function send(method, p, { token, headers = {}, body } = {}) {
  return new Promise(done => {
    const lib = require(base.protocol === 'https:' ? 'https' : 'http');
    const q = lib.request({ hostname: base.hostname.replace(/[[\]]/g, ''), port: base.port || (base.protocol === 'https:' ? 443 : 80), path: p, method, timeout: 15000, rejectUnauthorized: false /* development certificate on this machine */, headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest', ...(token ? { Authorization: 'Bearer ' + token } : {}), ...headers, ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {}) } }, r => {
      let t = ''; r.setEncoding('utf8'); r.on('data', d => { if (t.length < 60000) t += d; }); r.on('end', () => done({ s: r.statusCode, h: r.headers, t })); r.on('error', () => done({ s: 0, h: {}, t: '' })); });
    q.on('timeout', () => q.destroy()); q.on('error', () => done({ s: 0, h: {}, t: '' })); q.end(body);
  });
}
async function ask(...a) { let r = await send(...a); while (r.s === 429 && waits < 3) { waits++; await sleep(Math.min(+r.h['retry-after'] || 15, 60) * 1000); r = await send(...a); } return r; }
const kind = r => !r.s ? 'no-answer' : r.s === 429 ? 'limited' : r.s === 401 || r.s === 403 || (r.s >= 300 && r.s < 400 && /login|signin|authorize/i.test(r.h.location || '')) ? 'protected' : 'open';
const ACTS = new Set('send resend delete remove create update set add confirm approve reject cancel pay callback webhook generate sync import reset activate deactivate migrate seed run start stop execute logout clear mark toggle apply submit process notify upload unsubscribe'.split(' '));
const acts = p => p.replace(/([a-z])([A-Z])/g, '$1-$2').toLowerCase().split(/[^a-z]+/).some(w => ACTS.has(w));
const fill = (p, o) => p.replace(/\{([^}]+)\}/g, (_, n) => { const x = o.find(q => q && q.name === n), s = (x && x.schema) || {}; return s.format === 'uuid' || /id$/i.test(n) && s.type !== 'integer' ? '00000000-0000-0000-0000-000000000000' : s.type === 'integer' ? '0' : 'x'; });

(async () => {
  const sp = opt('--spec') || '/swagger/v1/swagger.json', got = await send('GET', sp); let spec; try { spec = JSON.parse(got.t.length < 60000 ? got.t : await full(sp)); } catch { stop(`No API description at ${sp} (status ${got.s || 'no answer'}). Is the application running in Development with Swagger? Give its path with --spec.`, 1); }
  const rows = [], add = (c, q, s, n = '') => rows.push([c, q, s, n]), guarded = [], VERBS = ['get', 'post', 'put', 'patch', 'delete'];
  for (const [p, item] of Object.entries(spec.paths || {})) for (const v of VERBS) {
    const o = item[v]; if (!o) continue; const q = fill(p, [...(item.parameters || []), ...(o.parameters || [])]), name = v.toUpperCase() + ' ' + p, body = o.requestBody && Object.keys(o.requestBody.content || {}).some(c => /json/.test(c)) && !Object.keys(o.requestBody.content).some(c => /form|text\/plain|octet/.test(c));
    if (v === 'get' ? acts(p) : v !== 'post' || !body) { add('not-tried', name, '-', v === 'get' ? 'the name suggests that it changes something' : 'could change data: read its code'); continue; }
    const how = v === 'get' ? {} : { headers: { 'Content-Type': 'application/x-not-supported' }, body: 'x' }, r = await ask(v.toUpperCase(), q, how), k = kind(r);
    add(k, name, r.s, k === 'open' && r.s >= 400 ? 'reached without login' : k === 'open' && v === 'post' ? 'ACCEPTED a body of the wrong type' : '');
    if (/\bat [\w.<>`]+\(.*\) in |Exception:|SqlException|Traceback \(most recent/.test(r.t)) add('error-detail', name, r.s, 'internal error text is returned');
    if (k === 'protected' && v === 'get') { guarded.push([name, q]); if (A) { const c = await ask('GET', q, { token: A }); if (c.s >= 200 && c.s < 300) add('customer', name, c.s, 'an ordinary customer gets data: is this meant for customers?'); } }
    if (k === 'protected' && v === 'post' && A) { const c = await ask('POST', q, { ...how, token: A }); if (kind(c) === 'open') add('customer', name, c.s, 'an ordinary customer gets past the permission check'); }
  }
  for (const [, q] of guarded.slice(0, 40)) for (const w of [q.toUpperCase(), q + '/', '/' + q]) { const r = await ask('GET', w); if (r.s >= 200 && r.s < 300 && !/<html/i.test(r.t.slice(0, 500))) add('bypass', 'GET ' + w, r.s, `${q} asks for a login, this spelling does not`); }
  // the settings that ABP and ASP.NET Boilerplate hand to every visitor: only names and lengths are kept
  for (const p of ['/api/abp/application-configuration', '/AbpUserConfiguration/GetAll']) { const r = await ask('GET', p); if (r.s !== 200) continue; let v = {}; try { const j = JSON.parse(await full(p)); v = ((j.result || j).setting || {}).values || {}; } catch { continue; } const x = Object.keys(v).filter(k => v[k] && String(v[k]).length > 7 && /(key|secret|token|password|passphrase|credential|connectionstring)$/i.test(k) && !/(site|public|publishable|widget)[-_]?key$/i.test(k)); if (x.length) add('secret-setting', 'GET ' + p, r.s, 'every visitor receives: ' + x.map(k => `${k} (${String(v[k]).length} characters)`).join(', ')); }
  const own = path.join(DATA, 'live-owned.tsv'); if (fs.existsSync(own) && A) for (const p of fs.readFileSync(own, 'utf8').split(/\r?\n/).map(l => l.split('\t')[0].trim()).filter(l => /^\/(?!\/)/.test(l))) {
    const a = await ask('GET', p, { token: A }); if (a.s < 200 || a.s > 299) { add('owner-check-failed', 'GET ' + p, a.s, 'customer A cannot read it, so nothing was compared'); continue; }
    if (B) { const b = await ask('GET', p, { token: B }); if (b.s >= 200 && b.s < 300) add('other-owner', 'GET ' + p, b.s, 'customer B reads a record of customer A'); else add('owner-only', 'GET ' + p, b.s, 'customer B is refused'); }
    const n = await ask('GET', p); if (n.s >= 200 && n.s < 300) add('other-owner', 'GET ' + p, n.s, 'a visitor reads a record of customer A');
  }
  const first = rows.find(r => r[0] === 'open' && r[1].startsWith('GET ') && r[2] === 200), cp = first ? first[1].slice(4) : '/', c = await ask('GET', /\{/.test(cp) ? '/' : cp, { headers: { Origin: 'https://not-yours.example' } });
  if (c.h['access-control-allow-origin'] === 'https://not-yours.example') add('cors', 'GET ' + cp, c.s, `any website may call the API${c.h['access-control-allow-credentials'] === 'true' ? ' with the visitor\'s login' : ''}`);
  const home = await ask('GET', '/'), miss = ['x-content-type-options', 'content-security-policy'].filter(h => !home.h[h]); if (miss.length) add('headers', 'GET /', home.s, 'missing: ' + miss.join(', '));
  if (opt('--login')) { // last, because it uses up the limit; the account does not exist
    const u = 'nobody-' + Math.random().toString(36).slice(2), js = on('--login-json'), body = js ? JSON.stringify({ userName: u, userNameOrEmailAddress: u, email: u + '@example.com', password: 'wrong' }) : new URLSearchParams({ grant_type: 'password', username: u, password: 'wrong', ...(opt('--client-id') ? { client_id: opt('--client-id') } : {}) }).toString(); let at = 0, last = 0;
    for (let i = 1; i <= 30 && !at; i++) { last = (await send('POST', opt('--login'), { headers: { 'Content-Type': js ? 'application/json' : 'application/x-www-form-urlencoded' }, body })).s; if (last === 429) at = i; }
    add('login-limit', 'POST ' + opt('--login'), last, at ? `stopped at try ${at}` : 'NO limit in 30 tries from one address');
  }
  fs.mkdirSync(DATA, { recursive: true }); fs.writeFileSync(path.join(DATA, 'live.tsv'), rows.map(r => r.map(x => String(x).replace(/[\t\r\n]+/g, ' ')).join('\t')).join('\n') + '\n'); fs.writeFileSync(path.join(DATA, 'live.json'), JSON.stringify({ code: codeHash(ROOT) }));
  const n = {}; for (const r of rows) n[r[0]] = (n[r[0]] || 0) + 1; console.log(`Live check: ${Object.entries(n).map(([k, v]) => `${k} ${v}`).join(' · ')}\n`);
  for (const k of ['secret-setting', 'other-owner', 'bypass', 'customer', 'login-limit', 'cors', 'error-detail', 'headers', 'owner-check-failed', 'open']) { const x = rows.filter(r => r[0] === k); if (x.length) console.log(`${k} (${x.length}):\n` + x.slice(0, 25).map(r => `  ${r[1]} ${r[2]} ${r[3]}`).join('\n') + (x.length > 25 ? `\n  +${x.length - 25} in data/live.tsv` : '')); }
  if (n.limited) console.log(`\n${n.limited} requests met the rate limit and say nothing.`); if (!A) console.log('\nNo customer token given: what a signed-in customer can reach was not tried.');
})();
function full(p) { return new Promise((ok, no) => require(base.protocol === 'https:' ? 'https' : 'http').get({ hostname: base.hostname.replace(/[[\]]/g, ''), port: base.port || (base.protocol === 'https:' ? 443 : 80), path: p, rejectUnauthorized: false }, r => { let t = ''; r.setEncoding('utf8'); r.on('data', d => t += d); r.on('end', () => ok(t)); }).on('error', no)); }
