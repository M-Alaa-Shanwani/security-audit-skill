// Method-by-method review. Loaded by scan.js for the commands "methods" and "next".
// It lists every method an outsider can call, follows what each one calls, marks what looks wrong, and hands out the
// code in packs until every method and every sensitive file has been read. It decides nothing: the reviewer does.
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto'), { spawnSync } = require('child_process');

// project files, also when the folder is not a git repository
function projectFiles(root) {
  const g = spawnSync('git', [...require('./git.js').SAFE, '-C', root, '-c', 'core.quotepath=off', 'ls-files', '-co', '--exclude-standard'], { encoding: 'utf8', maxBuffer: 1 << 28 }), out = [];
  const no = /(^|\/)(node_modules|\.git|\.claude|worktrees|bin|obj|publish|dist|security-reports)\//;
  if (g.status === 0) out.push(...g.stdout.split('\n').filter(Boolean));
  else (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name), r = path.relative(root, f).replace(/\\/g, '/'); if (e.isDirectory()) { if (!no.test(r + '/')) walk(f); } else out.push(r); } })(root);
  return out.filter(f => !no.test(f));
}

const LEGEND = {
  'SIBLING': 'most methods of this class need a permission, this one does not',
  'TWIN': 'the same operation is also reachable through a route with weaker protection',
  'COMMENTED-AUTH': 'an [Authorize] is commented out here',
  'WEAK-PERM': 'changes data but asks only for a view permission',
  'BY-ID': 'takes an id and never looks at the current user',
  'CALLER-ID': 'takes the user/customer id from the request',
  'CLIENT-VALUE': 'uses a price, status, role or paid flag sent by the caller',
  'WRITES': 'changes data',
  'GET-WRITES': 'changes data on a GET request',
  'SENSITIVE-OUT': 'the returned type has sensitive fields',
  'UNUSED': 'no screen or script in this repository calls it: maybe forgotten',
  'COSTS': 'sends SMS/email or calls a paid service',
  'FILES': 'touches files on disk',
  'FAIL-OPEN': 'an error is swallowed and the request goes on',
  'ERROR-OUT': 'returns the internal error text',
  'NO-FILTER': 'turns off a data filter or switches tenant',
  'NOT-HIDDEN': '[RemoteService(false)] is meant to close it, but another route still runs it (abp.md)',
  'SHARED-SETTING': 'writes a setting that counts for the whole platform, not only for the caller',
  'RACE': 'checks a counter/stock/balance, then writes it',
};
const WEIGHT = { SIBLING: 5, TWIN: 6, 'COMMENTED-AUTH': 6, 'WEAK-PERM': 6, 'BY-ID': 5, 'CALLER-ID': 5, 'CLIENT-VALUE': 5, WRITES: 3, 'GET-WRITES': 2, 'SENSITIVE-OUT': 4, UNUSED: 2, COSTS: 3, FILES: 3, 'FAIL-OPEN': 2, 'ERROR-OUT': 1, 'NO-FILTER': 3, 'NOT-HIDDEN': 5, 'SHARED-SETTING': 6, RACE: 2 };
const BASE = { OPEN: 10, PUBLIC: 9, 'BASE?': 9, LOGIN: 7, 'IN-METHOD': 6, FALLBACK: 6, 'CRUD-POLICY': 4, DELEGATED: 4, CONVENTION: 3, PERMISSION: 0 };
const RANK = { OPEN: 0, PUBLIC: 0, 'BASE?': 0, LOGIN: 1, FALLBACK: 1, 'IN-METHOD': 1, DELEGATED: 1, 'CRUD-POLICY': 2, CONVENTION: 2, PERMISSION: 2 };
const CORE = /(^|\/)(?!I[A-Z])\w*(Connect|Token|Auth(?!or\b)|Login|SignIn|Account|Otp|Password|Payment|Gateway|Webhook|Callback|Checkout|Cart|Coupon|Wallet|Refund|Payout|Upload|FileStorage|Middleware|HostModule|Startup|Program|ModelConvention|Proof|Signature|Encrypt|Order(?:Manager|AppService|Controller))\w*\.(cs|ts|js|py|php|java)$/i;
const NOT_CORE = /Dto\w*\.cs$|\.Contracts\/|Consts?\.cs$|Localization|Permissions?\.cs$|\.component\.ts$|\/proxy\/|wwwroot\/(?!.*(checkout|cart|account|auth))|Configuration\.cs$|author/i;

// brace matching that ignores strings and comments
const bare = s => s.replace(/@"(?:[^"]|"")*"|\$?"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'/g, '""').replace(/\/\/.*$/, '');
function endOf(lines, i) { let d = 0, on = false; for (let j = i; j < Math.min(lines.length, i + 600); j++) { const s = bare(lines[j]); for (const c of s) { if (c === '{') { d++; on = true; } else if (c === '}') d--; } if (on ? d <= 0 : /;\s*$/.test(s)) return j; } return Math.min(lines.length - 1, i + 40); }
const kebab = s => s.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase(), plain = n => n.replace(/Async$/, '');
const hash = t => crypto.createHash('sha1').update(t).digest('hex').slice(0, 12);

// ---------------------------------------------------------------- what has been read so far (also used by report.js)
const boring = l => !l.trim() || /^\s*(using |import |\/\/|\/\/\/|\*|\/\*|[{}()\];,]+\s*$|#(region|endregion)|namespace |private readonly [^=]*;|_\w+ = \w+;\s*$)/.test(l);
function readLog(dir) {
  const f = path.join(dir, 'reads.json'); let r = {}; try { r = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { /* first use */ }
  return {
    add(file, text, a, b) { const h = hash(text); if (!r[file] || r[file].h !== h) r[file] = { h, r: [] }; r[file].r.push([a, b]); },
    seen(file, text, n) { const x = r[file]; return !!x && (!text || x.h === hash(text)) && x.r.some(([a, b]) => n >= a && n <= b); },
    save() { if (!fs.existsSync(dir)) return; for (const k in r) { const s = r[k].r.sort((x, y) => x[0] - y[0]), o = []; for (const z of s) { const l = o[o.length - 1]; if (l && z[0] <= l[1] + 1) l[1] = Math.max(l[1], z[1]); else o.push([...z]); } r[k].r = o; } fs.writeFileSync(f, JSON.stringify(r)); },
  };
}

function run(cmd, x) {
  const { src, files, classes, methods, eps, chain, protection, short, mask, data, isRead, count } = x;
  const text = Object.fromEntries(files.map(z => [z.f, z])), cs = src.filter(z => /\.cs$/.test(z.f));

  // every method of the server code, private ones too
  const idx = {}, at = {}, fields = {};
  for (const z of cs) {
    let cls = null;
    for (let i = 0; i < z.lines.length; i++) {
      const l = z.lines[i]; if (/^\s*(\/\/|\/?\*)/.test(l)) continue;
      const c = l.match(/^\s*(?:\[.*\]\s*)?(?:(?:public|internal|private|protected|abstract|sealed|static|partial)\s+)*(?:class|record|struct)\s+(\w+)/); if (c) { cls = c[1]; const f = fields[cls] ||= {}; for (const m of z.text.matchAll(/\b(I?[A-Z]\w+)(?:<[^;(){}]*>)?\s+(_?[a-z]\w*)\s*[;,)=]/g)) f[m[2]] ||= m[1]; continue; }
      const m = cls && l.match(/^\s*(?:\[.*\]\s*)?(?:public|private|protected|internal)\s+(?:(?:async|virtual|override|new|sealed|static|internal)\s+)*([A-Za-z_][\w<>,\[\]?. ()]*?)\s+(\w+)\s*(?:<[^>]*>)?\s*\(/);
      if (!m || m[2] === cls || /\b(class|record|delegate|event)\b/.test(m[1])) continue;
      const e = endOf(z.lines, i), o = { cls, name: m[2], ret: m[1], f: z.f, n: i + 1, e: e + 1, body: z.lines.slice(i, e + 1).join('\n') };
      ((idx[cls] ||= {})[m[2]] ||= []).push(o); at[z.f + ':' + (i + 1)] = o;
    }
  }
  const impl = {}; for (const k in classes) for (const b of classes[k].bases) if (/^I[A-Z]/.test(b)) impl[b] ||= k;
  const typeOf = t => classes[t] && idx[t] ? t : impl[t] || (idx[t.replace(/^I(?=[A-Z])/, '')] ? t.replace(/^I(?=[A-Z])/, '') : '');
  const calls = m => {
    const out = [];
    for (const k of m.body.matchAll(/(?:\b(_?\w+)\s*\.\s*)?\b(\w+)\s*(?:<[^>()]*>)?\(/g)) {
      let c = ''; if (!k[1] || k[1] === 'this' || k[1] === 'base') { if (k[2] === m.name) continue; c = chain(m.cls).find(b => idx[b] && idx[b][k[2]]) || ''; } else c = typeOf((fields[m.cls] || {})[k[1]] || k[1]);
      const t = c && idx[c] && idx[c][k[2]]; if (t) out.push(...t);
    }
    return [...new Set(out)].filter(t => t !== m);
  };
  const reach = m => { const seen = new Set([m]); let q = [m]; for (let d = 0; d < 3; d++) { q = q.flatMap(calls).filter(t => !seen.has(t) && seen.add(t)); } seen.delete(m); return [...seen]; };

  // ---------------------------------------------------------------- entry points
  const list = [], add = (e, o) => list.push({ ...o, p: e.p, shown: e.shown, kind: e.kind, attrs: e.attrs || '', name: e.name, cls: e.cls });
  for (const e of eps) add(e, !e.inherited && at[e.f + ':' + e.n] || { f: e.f, n: e.n, e: e.n + e.body.split('\n').length - 2, body: e.body, ret: '' });
  for (const m of methods) { const ch = chain(m.cls); const kind = ch.some(b => /^(Hub|AbpHub)$/.test(b)) ? 'hub' : ch.some(b => /PageModel$/.test(b)) && /^On(Get|Post|Put|Delete)/.test(m.name) ? 'page' : ''; if (kind && !eps.some(e => e.f === m.f && e.n === m.n)) { const p = protection(m); if (p !== 'HIDDEN') add({ ...m, kind, p }, at[m.f + ':' + m.n] || { f: m.f, n: m.n, e: m.n + 20, body: m.body, ret: '' }); } }
  const ROUTE = [/\.\s*Map(Get|Post|Put|Delete|Patch|Hub<\w+>)\s*\(\s*["'$]([^"']*)/, /\b(?:app|router|api|server|fastify)\s*\.\s*(get|post|put|delete|patch|all)\s*\(\s*['"`]([^'"`]*)/, /^\s*@(?:\w+\.)?(get|post|put|delete|patch|Get|Post|Put|Delete|Patch|(?:Get|Post|Put|Delete|Patch|Request)Mapping)\s*\(\s*['"]?([^'")]*)/, /Route::(get|post|put|delete|patch|any)\s*\(\s*['"]([^'"]*)/];
  for (const z of src) {
    if (!/\.(cs|js|ts|py|php|java)$/.test(z.f) || /\/proxy\/|wwwroot\/|angular/i.test(z.f)) continue; const isCs = /\.cs$/.test(z.f);
    z.lines.forEach((l, i) => {
      if (/^\s*(\/\/|\*|#)/.test(l)) return; const m = (isCs ? ROUTE.slice(0, 1) : ROUTE.slice(1)).map(r => l.match(r)).find(Boolean); if (!m) return;
      const e = isCs || /\.(js|ts|php)$/.test(z.f) ? endOf(z.lines, i) : Math.min(z.lines.length - 1, i + 30), body = z.lines.slice(i, e + 1).join('\n'), near = z.lines.slice(Math.max(0, i - 4), i).join('\n') + body.slice(0, 600);
      add({ kind: 'route', cls: 'route', name: `${m[1].toUpperCase()} ${m[2] || '/'}`, p: /AllowAnonymous|permitAll|@Public/.test(near) ? 'PUBLIC' : /RequireAuthorization|requireAuth|authenticate|isAuth|UseGuards|PreAuthorize|Secured|login_required|Depends\(|middleware\(\s*\[?['"]auth|passport|verifyToken/i.test(near) ? 'LOGIN' : 'OPEN' }, { f: z.f, n: i + 1, e: e + 1, body, ret: '' });
    });
  }
  const dup = {}; for (const m of list) { const k = `${m.cls}.${plain(m.name)}`; dup[k] = (dup[k] || 0) + 1; m.key = k + (dup[k] > 1 ? '#' + dup[k] : ''); }

  // ---------------------------------------------------------------- signals
  const words = new Set(); for (const z of files) if (!z.test && /\.(ts|tsx|js|jsx|vue|html|liquid|cshtml|razor|dart)$/.test(z.f) && !/\/proxy\//.test(z.f)) for (const w of z.text.match(/[A-Za-z][\w-]{2,}/g) || []) words.add(w.toLowerCase());
  const hasFront = words.size > 200, used = m => { const n = plain(m.name), noVerb = n.replace(/^(Get|Post|Put|Create|Update|Delete)(?=[A-Z])/, ''), r = [...m.attrs.matchAll(/"([^"]+)"/g)].flatMap(q => q[1].split('/')).filter(q => /^[\w-]{3,}$/.test(q)); return [n, kebab(n), noVerb, kebab(noVerb), ...r].some(w => words.has(w.toLowerCase())); };
  const WRITE = /\.(Insert|Update|Delete|HardDelete|Remove)(Many|Direct|ByIds?)?Async\s*\(|SaveChanges(Async)?\s*\(|Execute(Update|Delete|Sql\w*)(Async)?\s*\(|\b(insert|update|delete|save|destroy)(One|Many)?\s*\(.*\breq\./, USER = /CurrentUser\b|GetUserId\s*\(|User\.(Identity|Find|Claims)|req\.user|request\.user|_currentUser|AbpSession\b/;
  const SENS = /\b(Password\w*|\w*Secret\w*|\w*Token|Otp\w*|VerificationCode|SecurityStamp|Cost\w*|PurchasePrice|NationalId|I[dD](?:Image|Photo|Number|Card)\w*|Iban|CardNumber|PhoneNumber|Mobile\w*|Email\w*|BirthDate)\s*\{\s*get/g;
  const typeText = {}; for (const z of files) if (/\.cs$/.test(z.f) && !z.test) for (const m of z.text.matchAll(/\b(?:class|record)\s+(\w+)/g)) typeText[m[1]] ||= { t: z.text.slice(m.index, m.index + 6000).split(/\n\s*(?:public|internal)\s+(?:\w+\s+)*class\s/)[0], f: z.f };
  const outFields = ret => { const s = new Set(), done = new Set(); let q = ret.match(/[A-Z]\w+/g) || []; for (let d = 0; d < 3; d++) { const nx = []; for (const t of q) { if (done.has(t) || !typeText[t]) continue; done.add(t); for (const m of typeText[t].t.matchAll(SENS)) s.add(m[1]); nx.push(...[...typeText[t].t.matchAll(/public\s+(?:virtual\s+)?(?:List|IList|ICollection|IEnumerable|PagedResultDto)?<?\s*([A-Z]\w+Dto)\b/g)].map(m => m[1]), ...((typeText[t].t.match(/^(?:class|record)\s+\w+[^{]*:\s*([^{]+)/) || [])[1] || '').match(/[A-Z]\w+/g) || []); } q = nx; } return [...s]; };
  const permOf = m => { const a = m.attrs + ' ' + ((classes[m.cls] || {}).attrs || ''); const g = [...a.matchAll(/Authorize\s*\(\s*(?:Policy\s*=\s*)?([\w.]+|"[^"]+")/g)].map(q => q[1].replace(/"/g, '')); return g[0] || ''; };
  const sib = {}; for (const m of list) if (m.kind === 'service' || m.kind === 'controller') { const s = sib[m.cls] ||= [0, 0]; s[1]++; if (RANK[m.p] === 2) s[0]++; }
  for (const m of list) {
    m.reach = m.kind === 'route' ? [] : reach(m); const near = m.body + '\n' + m.reach.filter(t => calls(m).includes(t)).map(t => t.body).join('\n'), all = m.body + '\n' + m.reach.map(t => t.body).join('\n');
    const sig = m.sig = [], weak = RANK[m.p] < 2, sign = (m.body.split(/\)\s*(?:where[^{]*)?(?:\{|=>)/)[0] || '').replace(/^[^(]*\(/, ''), z = text[m.f], isGet = /HttpGet/.test(m.attrs) || (m.kind === 'service' && /^(Get|Find|List)/.test(m.name) && !/Http(Post|Put|Delete)/.test(m.attrs)), writes = WRITE.test(all);
    const on = (k, c) => { if (c) sig.push(k); };
    on('SIBLING', weak && m.p !== 'DELEGATED' && sib[m.cls] && sib[m.cls][1] >= 3 && sib[m.cls][0] / sib[m.cls][1] >= 0.6);
    on('COMMENTED-AUTH', z && z.lines.slice(Math.max(0, m.n - 6), m.n).some(l => /^\s*\/\/+\s*\[.*Authorize/.test(l)));
    const perm = permOf(m), last = perm.split('.').pop(); m.perm = perm;
    on('WEAK-PERM', m.p === 'PERMISSION' && writes && !isGet && /^(Default|View\w*|Read|List|Get\w*|Show)$/i.test(last) && !/^(Get|Find|Export|Search|List)/.test(m.name));
    const idParam = /\b(Guid|int|long|string)\??\s+\w*(id|Id|ID|number|Number|code|Code|email|Email|phone|Phone)\b/.test(sign);
    on('BY-ID', weak && idParam && !USER.test(all));
    on('CALLER-ID', weak && (/\b(userId|customerId|ownerId|creatorId|storeId)\b/i.test(sign) || /\b(input|dto|request|model)\.(User|Customer|Owner|Creator|Store)Id\b/i.test(m.body)));
    on('CLIENT-VALUE', weak && /\b(input|dto|request|model|cart|order)\.\w*(Price|Total|Vat|Tax|Discount|Amount|IsPaid|Paid|PaymentStatus|OrderStatus|Cost|Role(Name)?s?|IsAdmin|IsActive|ShippingFee)\b/i.test(near) && writes);
    on(isGet ? 'GET-WRITES' : 'WRITES', writes);
    const out = weak ? outFields(m.ret) : []; m.out = out; on('SENSITIVE-OUT', out.length);
    on('UNUSED', hasFront && m.kind !== 'page' && !used(m));
    on('COSTS', weak && /SmsSender|SendSms|SendMessageAsync|EmailSender|SendEmail|OpenAi|openai\.com|maps\.googleapis|SendCode/i.test(all));
    on('FILES', /File\.(Write|Delete|Copy|Move|Open|Create|ReadAll)|Path\.Combine|IFormFile|IRemoteStreamContent|SaveAsync\(.*[Ss]tream/.test(m.body));
    on('FAIL-OPEN', /catch\s*(\([^)]*\))?\s*\{\s*(\/\/[^\n]*\s*)?(\}|return\s+(true|Ok\(|input|result))/.test(near));
    on('ERROR-OUT', /(return|Json|Ok|BadRequest|Content|StatusCode)[^;]*\b(ex|e|exception)\.(Message|ToString|StackTrace)/.test(m.body));
    on('NOT-HIDDEN', m.shown && weak); on('SHARED-SETTING', weak && /SetGlobalAsync\s*\(|ChangeSettingForApplicationAsync\s*\(/.test(all));
    on('NO-FILTER', /IgnoreQueryFilters|DataFilter\.Disable|CurrentTenant\.Change\(\s*(input|tenantId|request)/.test(near));
    on('RACE', writes && /if\s*\([^)]*\b\w*(Stock|Quantity|Balance|Used|UsageCount|Limit)\w*\s*[<>]/.test(near));
  }
  if (cmd === 'logic' || cmd === 'logic-map') {
    const LOGIC = require('./logic.js'), every = Object.values(at); every.byName = {}; for (const m of every) (every.byName[m.name] ||= []).push(m);
    const memo = new Map(), once = m => memo.get(m) || memo.set(m, calls(m)).get(m), subjects = LOGIC.build({ src, classes, list, all: every, calls: once, rank: RANK, short, mask });
    LOGIC.save(data, subjects, short); const seenLog = readLog(data), fresh = why => { const c = [...why.matchAll(/([\w./-]+\.\w+):(\d+)/g)]; return c.length > 0 && c.every(([, f, n]) => src.some(z => ('/' + z.f).endsWith('/' + f) && seenLog.seen(z.f, z.text, +n))); }; // edited code asks for a new decision
    if (cmd === 'logic') console.log(LOGIC.print(data, subjects, short, count, fresh));
    return { reachable: list.length, values: subjects.length, weak: subjects.filter(s => s.weak).length };
  }
  for (const m of list) if (m.kind === 'controller') for (const t of calls(m)) { const o = list.find(q => q.f === t.f && q.n === t.n); if (o && RANK[o.p] < RANK[m.p] && !o.sig.includes('TWIN')) { o.sig.unshift('TWIN'); o.twin = `${m.key} is ${m.p}`; } }
  for (const m of list) m.score = BASE[m.p] + m.sig.reduce((a, s) => a + WEIGHT[s], 0);
  // a permission on the method and nothing odd about it: decided by pattern, everything else must be read
  const odd = m => m.sig.some(s => ['WEAK-PERM', 'COMMENTED-AUTH', 'ERROR-OUT', 'NO-FILTER', 'FILES', 'GET-WRITES', 'FAIL-OPEN', 'RACE'].includes(s)), queue = list.filter(m => RANK[m.p] < 2 || m.p !== 'PERMISSION' || odd(m)).sort((a, b) => b.score - a.score || a.f.localeCompare(b.f) || a.n - b.n);

  // ---------------------------------------------------------------- guards that may not guard
  const leads = [], lead = (k, h, t) => leads.push({ k, at: `${short(h.f)}:${h.n}`, t });
  const spell = {}, FRONT = /\.(json|ts|js|html|config|liquid)$/; for (const z of src) if (!/generate-proxy|\/i18n\/|locali[sz]ation/i.test(z.f)) for (const m of z.text.matchAll(/["']([A-Za-z][\w.\-]{3,40})["']/g)) { const s = (spell[m[1].toLowerCase()] ||= {}), o = s[m[1]] ||= { front: 0, where: z.f }; if (FRONT.test(z.f)) { o.front++; o.where = z.f; } }
  const cfg = {}; for (const z of files) if (/appsettings(\.Production)?\.json$/i.test(z.f) && !z.test) { try { const flat = (o, k) => { for (const q in o) o[q] && typeof o[q] === 'object' && !Array.isArray(o[q]) ? flat(o[q], k + q + ':') : (cfg[(k + q).toLowerCase()] = o[q]); }; flat(JSON.parse(z.text.replace(/^\s*\/\/.*$/gm, '')), ''); } catch { /* not plain JSON */ } }
  const seenKey = new Set();
  for (const z of cs) z.lines.forEach((l, i) => {
    const h = { f: z.f, n: i + 1 };
    if (/^\s*\/\/+\s*\[.*(Authorize|ValidateAntiForgery|EnableRateLimiting)/.test(l)) lead('commented-out protection', h, l.trim().slice(0, 90));
    if (/^\s*(\/\/|\*)/.test(l)) return;
    if (/Headers\s*(\[|\.TryGetValue\(|\.Get\w*\()\s*"(X-Forwarded-For|X-Real-IP|CF-Connecting-IP|True-Client-IP)"/i.test(l)) lead('visitor address taken from a header', h, 'anyone can send this header: is it read only when the connection comes from the known proxy? A limit or log keyed on it is worth nothing otherwise');
    if (/Known(Networks|Proxies|IPNetworks)\.Clear\(/.test(l) && !/Known(Networks|Proxies|IPNetworks)\.Add\(/.test(z.text)) lead('visitor address taken from a header', h, 'the list of trusted proxies is emptied and never filled: every sender is believed');
    if (/\bif\s*\(\s*(true|false)\s*\)|\|\|\s*true\b|&&\s*false\b/.test(l)) lead('condition is constant', h, l.trim().slice(0, 90));
    if (!/IgnoreCase|ToLower|ToUpper/.test(l)) for (const m of l.matchAll(/(?:==|!=|\bEquals\s*\([^"]*|\bcase|\bis)\s*"([A-Za-z][\w.\-]{3,40})"/g)) { const s = spell[m[1].toLowerCase()] || {}, mine = s[m[1]] || { front: 0 }, other = Object.entries(s).filter(([k, v]) => k !== m[1] && v.front); if (!mine.front && other.length && !/ToLower|ToUpper/.test(z.lines.slice(Math.max(0, i - 6), i).join())) lead('compares with a spelling nobody sends', h, `code expects "${m[1]}", ${short(other[0][1].where)} has "${other[0][0]}"`); }
    for (const m of l.matchAll(/(?:GetValue(?:<[^>]+>)?\(|onfiguration\[|GetSection\()\s*"((?:\w+:)+\w+)"/g)) { const k = m[1].toLowerCase(); if (seenKey.has(k) || !/secur|auth|requir|enabl|disabl|verif|valid|secret|harden|mfa|captcha|turnstile|limit|allow/i.test(m[1])) continue; seenKey.add(k); const v = cfg[k], none = !(k in cfg) && !Object.keys(cfg).some(q => q.startsWith(k + ':')); if (none || v === false || v === '' || v === null) lead('protection depends on a setting', h, `${m[1]} is ${none ? 'not in appsettings (which default applies?)' : v === false ? 'false' : 'empty'}`); }
    if (/\bPath\b.*(StartsWith|Equals|Contains|==)|lowerPath\.(StartsWith|Equals)|StartsWithSegments/.test(l) && /Middleware|Module|Startup|Program|Filter/.test(z.f)) lead('protection chosen by URL text', h, l.trim().slice(0, 110));
  });
  for (const z of cs) { const o = n => z.lines.findIndex(l => new RegExp('^\\s*app\\.' + n + '\\s*\\(').test(l)); const [an, az, rl, ro] = ['UseAuthentication', 'UseAuthorization', 'UseRateLimiter', 'UseRouting'].map(o); if (an >= 0 && az >= 0 && az < an) lead('pipeline order', { f: z.f, n: az + 1 }, 'UseAuthorization runs before UseAuthentication'); if (rl >= 0 && ro >= 0 && rl < ro) lead('pipeline order', { f: z.f, n: rl + 1 }, 'UseRateLimiter before UseRouting: policies on endpoints do not apply'); }
  for (const z of cs) {
    const near = (i, r) => z.lines.slice(Math.max(0, i - 6), i + 7).some(l => r.test(l) && !/^\s*\/\//.test(l));
    z.lines.forEach((l, i) => { if (/^\s*\/\//.test(l)) return;
      if (/IsAuthenticated/.test(l) && /RateLimit/i.test(z.text) && near(i, /RateLimitPartition|GetNoLimiter|Limiter|limit/i)) lead('rate limit depends on being signed in', { f: z.f, n: i + 1 }, 'can a signed-in customer guess codes and passwords of others without a limit? ' + l.trim().slice(0, 60));
      if (/GetNoLimiter/.test(l)) lead('rate limit depends on being signed in', { f: z.f, n: i + 1 }, 'who gets no limit at all? ' + l.trim().slice(0, 60)); });
  }
  const byKind = {}; for (const l of leads) (byKind[l.k] ||= []).push(l); const pathLeads = byKind['protection chosen by URL text'] || [];

  // endpoints that come from a package: nobody sees them in the code, so nobody reviews them
  const FW = { Account: 'register, login, forgot and reset password', Identity: 'users and roles', PermissionManagement: 'permission grants', SettingManagement: 'settings, email server', TenantManagement: 'tenants', FeatureManagement: 'features', CmsKit: 'pages, comments, media' }, inherited = [];
  for (const z of cs) for (const m of z.text.matchAll(/typeof\s*\(\s*(Abp(\w+?)(?:Public|Admin)?(?:HttpApi|Web(?:OpenIddict|IdentityServer)?)Module)\s*\)/g)) if (FW[m[2]] && !inherited.some(q => q.k === m[1])) inherited.push({ k: m[1], t: `adds ${FW[m[2]]} endpoints`, f: z.f });
  for (const k in classes) for (const b of classes[k].bases || []) { const b0 = b.replace(/<.*/, ''); if (!classes[b0] && /^(Account|Profile|IdentityUser|IdentityRole|Tenant|Permission)\w*(AppService|Controller)$/.test(b0)) inherited.push({ k: `${k} : ${b0}`, t: 'every public method of the base that is not overridden stays reachable' }); }
  for (const z of cs) z.lines.forEach((l, i) => { if (!/^\s*\/\//.test(l) && /\bMapIdentityApi\s*</.test(l)) inherited.push({ k: 'MapIdentityApi', t: 'adds register, login, reset endpoints', f: z.f }); });

  // ---------------------------------------------------------------- state and output
  fs.mkdirSync(data, { recursive: true });
  const REV = path.join(data, 'methods-review.tsv'), rows = fs.existsSync(REV) ? fs.readFileSync(REV, 'utf8').split(/\r?\n/).filter(l => l && !/^#/.test(l)).map(l => l.split('\t')) : [], done = new Set(rows.map(r => r[0].trim()));
  const core = src.filter(z => CORE.test('/' + z.f) && !NOT_CORE.test(z.f) && /\.cs$|\.(ts|js|py|php|java)$/.test(z.f) && /\b(if|return|await|throw|foreach|for|switch)\b|=>/.test(z.text) && z.lines.length > 8), log = readLog(data);
  fs.writeFileSync(path.join(data, 'methods.tsv'), '#Key\tProtection\tSignals\tWhere\tPermission\tQueue\n' + list.map(m => [m.key, m.p, m.sig.join(' '), `${short(m.f)}:${m.n}`, m.perm || '', queue.includes(m) ? 'read' : 'pattern'].join('\t')).join('\n') + '\n');
  fs.writeFileSync(path.join(data, 'leads.tsv'), leads.map(l => [l.k, l.at, mask(l.t)].join('\t')).join('\n') + '\n');
  // a decision counts only for the version of the code that was shown: edit the file and its methods come back
  const current = m => log.seen(m.f, text[m.f] && text[m.f].text, m.n), left = queue.filter(m => !done.has(m.key) || !current(m)), unread = z => z.lines.reduce((a, l, i) => a + (!boring(l) && !log.seen(z.f, z.text, i + 1) ? 1 : 0), 0);

  if (cmd === 'methods') {
    const P = [], p = s => P.push(s), n = {}; for (const m of list) n[m.p] = (n[m.p] || 0) + 1; const sc = {}; for (const m of queue) for (const s of m.sig) sc[s] = (sc[s] || 0) + 1;
    p(`# METHOD REVIEW: ${list.length} reachable methods (${Object.entries(n).map(([k, v]) => k + ' ' + v).join(', ')})`);
    p(`To read: ${queue.length} methods (${left.length} without a decision) and ${core.length} sensitive files (${core.reduce((a, z) => a + unread(z), 0)} code lines not read yet). The other ${list.length - queue.length} carry a named permission and nothing odd: decided by pattern.`);
    p('\n## Signals\n' + Object.entries(LEGEND).filter(([k]) => sc[k]).map(([k, v]) => `${k} (${sc[k]}): ${v}`).join('\n'));
    for (const k of ['SIBLING', 'TWIN', 'COMMENTED-AUTH', 'WEAK-PERM']) { const a = queue.filter(m => m.sig.includes(k)); if (a.length) p(`\n${k}: ` + a.slice(0, 25).map(m => `${m.key}${m.twin ? ` (${m.twin})` : ''}`).join(', ') + (a.length > 25 ? ` +${a.length - 25}` : '')); }
    const un = queue.filter(m => m.sig.includes('UNUSED') && RANK[m.p] < 2); if (un.length) p(`\nForgotten? weakly protected and called by no screen (${un.length}; a mobile app may still use them): ` + un.slice(0, 40).map(m => m.key).join(', ') + (un.length > 40 ? ` +${un.length - 40}` : ''));
    p('\n## Guards that may not guard — follow each one to its end'); for (const k in byKind) { if (k === 'protection chosen by URL text') continue; p(`${k} (${byKind[k].length}):`); byKind[k].slice(0, 14).forEach(l => p(`  ${l.at} ${mask(l.t)}`)); if (byKind[k].length > 14) p(`  +${byKind[k].length - 14} in data/leads.tsv`); }
    if (pathLeads.length) p(`protection chosen by URL text (${pathLeads.length}): try other case, a trailing slash, encoding and a second route to the same method: ${pathLeads.slice(0, 8).map(l => l.at).join(', ')}`);
    if (inherited.length) p('\nEndpoints from packages, not in the list above. Is each one needed, and does it follow your own rules (code before register, limits, lockout)?\n' + inherited.map(q => `  ${q.k}: ${q.t}`).join('\n'));
    p('\n## Next: scan.js next P — repeat until it says DONE'); console.log(P.join('\n')); return;
  }

  // next: one pack of code
  const LIMIT = count || 26000; let total = 0; const out = [], shownNow = new Set();
  const GAP = '  (lines already shown are left out)', put = s => { out.push(s); total += s.length + 1; };
  const dump = (f, a, b, force) => { const z = text[f]; if (!z) return; let gap = false; for (let i = a; i <= b; i++) { const l = z.lines[i - 1]; if (l === undefined || boring(l)) continue; if (!force && log.seen(f, z.text, i)) { gap = true; continue; } put(`${i}|${mask(l).replace(/^\s+/, s => ' '.repeat(Math.min(8, s.replace(/\t/g, '    ').length >> 2)))}`.slice(0, 240)); } if (gap && out[out.length - 1] !== GAP) put(GAP); log.add(f, z.text, a, b); };
  const was = new Set(JSON.parse(fs.existsSync(path.join(data, 'shown.json')) ? fs.readFileSync(path.join(data, 'shown.json'), 'utf8') : '[]')), pend = left.filter(m => !was.has(m.key) || !current(m));
  const shownBefore = left.length - pend.length;
  if (shownBefore) put(`(${shownBefore} methods were shown earlier and still have no line in methods-review.tsv${pend.length ? '' : ': ' + left.map(m => m.key).join(', ')})\n`);
  for (const m of pend) {
    if (total > LIMIT * 0.86) break; shownNow.add(m.key);
    put(`\n### ${m.key} · ${m.p}${m.perm ? ' ' + m.perm : ''} · ${short(m.f)}:${m.n}${m.sig.length ? ' · ' + m.sig.join(' ') : ''}${m.twin ? ` (${m.twin})` : ''}${m.out && m.out.length ? ` {${m.out.slice(0, 8).join(',')}}` : ''}`);
    const z = text[m.f], fully = z && Array.from({ length: m.e - m.n + 1 }, (_, i) => m.n + i).every(i => boring(z.lines[i - 1] || '') || log.seen(m.f, z.text, i));
    if (fully) put('  (code already shown)'); else dump(m.f, m.n, Math.min(m.e, m.n + 160), true);
    if (RANK[m.p] < 2 && m.kind !== 'route') { const near = calls(m); for (const t of near) { if (total > LIMIT) break; const tz = text[t.f]; if (!log.seen(t.f, tz.text, t.n) && t.e - t.n < 90) { put(`  -> ${t.cls}.${t.name} ${short(t.f)}:${t.n}`); dump(t.f, t.n, t.e, true); } } const deep = m.reach.filter(t => !near.includes(t)); if (deep.length) put(`  deeper: ${deep.slice(0, 6).map(t => `${t.cls}.${t.name} ${short(t.f)}:${t.n}`).join(', ')}${deep.length > 6 ? ` +${deep.length - 6}` : ''}`); }
  }
  let files2 = 0; const rest = pend.length - shownNow.size;
  if (!rest) for (const z of core.filter(unread)) { if (total > LIMIT * 0.86) break; put(`\n## FILE ${short(z.f)}`); files2++; let i = 1; for (; i <= z.lines.length && total < LIMIT; i += 20) dump(z.f, i, Math.min(z.lines.length, i + 19), false); }
  const shownFile = path.join(data, 'shown.json'), prev = fs.existsSync(shownFile) ? JSON.parse(fs.readFileSync(shownFile, 'utf8')) : []; fs.writeFileSync(shownFile, JSON.stringify([...new Set([...prev, ...shownNow])])); log.save();
  const lines = core.reduce((a, z) => a + unread(z), 0);
  console.log((pend.length || files2 ? 'Write one line per method to data/methods-review.tsv:  Key  ok|public|fix|ask  Severity  Why (file:line)  Control\n' : '') + out.join('\n') + `\n\n## ${rest || lines ? `Left: ${rest} methods, ${lines} code lines in sensitive files` : left.length ? 'DONE reading. Methods without a decision are listed first; record them, then write verdicts.tsv' : 'DONE: every method has a decision and every sensitive file was read'}`);
}
module.exports = { projectFiles, run, readLog, hash, boring };
