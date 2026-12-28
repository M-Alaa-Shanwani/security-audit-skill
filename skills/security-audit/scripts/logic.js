// Business-rule review. Loaded by methods.js for "scan.js logic" and for the count in the digest.
// Reading method by method misses rules that are spread over several of them. This groups the values that rules are about
// (states, money, counters, roles, owners) with EVERY place that writes them and who can reach that place.
// It decides nothing: the reviewer states the rule and looks for the path that breaks it.
'use strict';
const fs = require('fs'), path = require('path');

const KINDS = [
  ['role', 'AC-02', /^(role(name|id|s)?|isadmin|isstaff|isowner|permissions?)$/i, 'Who may hand out this right, and can people give it to themselves or to someone above them?'],
  ['money', 'BL-02', /^\w*(price|total|subtotal|amount|discount|vat|tax|fee|cost)$/i, 'Is it computed here from stored data, or taken from the caller? Does it still match after the lines, coupon or currency change? Negative, zero, rounding?'],
  ['balance', 'BL-05', /^\w*(balance|credit|points|wallet)$/i, 'Is value conserved: does every plus have its minus? What happens on a retry, a refund of a refund, two requests at once, a negative amount?'],
  ['counter', 'BL-08', /^\w*(stock|quantity|qty|usedcount|usagecount|timesused|numberofuses?|attempts?|remaining\w*|capacity|seats?|\w+count)$/i, 'Can it go below zero or past its limit? Two requests at once? Is it given back exactly once on cancel or failure?'],
  ['state', 'BL-03', /^(\w*(status|state|stage)|is(paid|approved|confirmed|verified|cancell?ed|completed|closed|locked|submitted|published|refunded|used|active|accepted|rejected|expired|graded|blocked|banned)|\w*(enddate|expir(y|es|ation)\w*|validuntil))$|^Is(?!Deleted$|\w*(Email|Sms|Notif))[A-Z]\w+$/i, 'Which moves are allowed, and does each writer check the current value first? Can a step be skipped, repeated, done backwards, or done by the wrong person?'],
  ['owner', 'AC-03', /^(owner|customer|user|creator|student|teacher|seller|vendor|assigned\w*|parent|store)id$/i, 'Does it come from the signed-in user or from the request? Can a record that already has an owner change hands?'],
];
const kindOf = f => /^is[a-z]*$/.test(f) && !/^is(paid|approved|confirmed|verified|cancell?ed|completed|closed|locked|used|active|expired|blocked|banned|admin|staff|owner)$/.test(f) ? undefined : KINDS.find(k => k[2].test(f));
const WRITE = /(?:\b(\w+)\s*(?:\?|!)?\.\s*)?\b([A-Za-z]\w*)\s*(\+\+|--|\+=|-=|=(?![=>]))\s*([^;]*)/g;
const REQUEST = /\b(input|dto|request|model|command|req\.(body|query|params)|Request\.(Query|Form|Headers|Cookies)|request\.(POST|GET|data|json|form|args))\b/;
const SERVER = /\.(js|ts|py|php|java)$/, CLIENT = /wwwroot\/|\/proxy\/|angular|(^|\/)(client|frontend|web\/src|components?|pages)\//i;
const low = s => s.charAt(0).toUpperCase() + s.slice(1);

function build({ src, classes, list, all, calls, rank, short, mask }) {
  // which class owns a field; DTOs carry values, they are not the record
  const stored = new Set(); for (const z of src) if (/\.cs$/.test(z.f)) for (const m of z.text.matchAll(/\b(?:DbSet|I\w*Repository|IMongoCollection)<\s*(\w+)/g)) stored.add(m[1]);
  const record = c => stored.has(c) || !!classes[c] && classes[c].bases.some(b => /Entity|AggregateRoot/.test(b));
  for (const c of Object.keys(classes)) if (record(c)) for (const m of classes[c].text.matchAll(/(?:Collection|List|Enumerable|Set)<\s*(\w+)\s*>\??\s+\w+\s*(?:\{\s*get|=>)/g)) if (classes[m[1]]) stored.add(m[1]); // order lines belong to the order
  const known = Object.keys(classes).some(record);
  const holders = {}, named = /(Dto|Input|Output|Request|Response|Model|ViewModel|Eto|CacheItem|Command|Query|Options|Consts?)$/, DTO = { test: c => known ? !record(c) : named.test(c) };
  for (const z of src) if (/\.cs$/.test(z.f)) { let cls = ''; for (const l of z.lines) { const c = l.match(/^\s*(?:\[.*\]\s*)?(?:(?:public|internal|abstract|sealed|partial)\s+)*(?:class|record)\s+(\w+)/); if (c) { cls = c[1]; continue; } const p = cls && l.match(/^\s*(?:public|protected|internal)\s+(?:(?:virtual|override|required)\s+)*[\w<>?.,\[\] ]+\s+(\w+)\s*\{\s*get/); if (p && kindOf(p[1])) (holders[p[1].toLowerCase()] ||= new Set()).add(cls); } }
  const owner = (field, recv, m) => {
    const own = [...(holders[field.toLowerCase()] || [])]; if (!own.length) return '';
    if ((!recv || recv === 'this') && own.includes(m.cls)) return DTO.test(m.cls) ? '' : m.cls;
    const rec = own.filter(c => !DTO.test(c));
    if (recv && recv !== 'this') { const r = recv.replace(/^_/, '').toLowerCase(), t = m.body.match(new RegExp('\\b' + recv + '\\s*=\\s*new\\s+(?:\\w+\\.)*([A-Z]\\w+)')) || m.body.match(new RegExp('\\b([A-Z]\\w+)\\??\\s+' + recv + '\\b')); if (t && own.includes(t[1])) return DTO.test(t[1]) ? '' : t[1]; if (t && classes[t[1]] && DTO.test(t[1])) return ''; const hit = rec.find(c => c.toLowerCase() === r) || rec.filter(c => r.endsWith(c.toLowerCase()) || c.toLowerCase().endsWith(r)).sort((a, b) => b.length - a.length)[0]; if (hit) return hit; if (/dto|output|result|viewmodel|^vm$/.test(r)) return ''; }
    else { const before = m.upTo.match(/new\s+([A-Z]\w+)\s*(?:\([^{}]*\))?\s*\{[^{}]*$/); if (before) return DTO.test(before[1]) ? '' : own.includes(before[1]) ? before[1] : ''; }
    return rec.length === 1 ? rec[0] : rec.length && recv && kindOf(field)[0] !== 'owner' ? '?' : '';
  };
  // who calls a method, also when the call goes through a loaded record (order.Cancel()) whose type the text does not name
  const defs = {}; for (const m of all) (defs[m.name] ||= new Set()).add(m.cls);
  const callers = new Map(), link = (t, m) => { if (t !== m) (callers.get(t) || callers.set(t, new Set()).get(t)).add(m); };
  for (const m of all) { for (const t of calls(m)) link(t, m); for (const k of m.body.matchAll(/\.\s*(\w+)\s*\(/g)) if (defs[k[1]] && defs[k[1]].size === 1) for (const t of all.byName[k[1]]) link(t, m); }
  const entryAt = {}; for (const e of list) (entryAt[e.f + ':' + e.n] ||= []).push(e);
  const entries = m => { const seen = new Set([m]), out = []; let q = [m]; for (let d = 0; d < 6 && q.length; d++) { const nx = []; for (const x of q) { out.push(...(entryAt[x.f + ':' + x.n] || [])); for (const c of callers.get(x) || []) if (!seen.has(c)) { seen.add(c); nx.push(c); } } q = nx; } return [...new Set(out)]; };

  const subjects = {}, put = (name, field, w) => { const k = kindOf(field), s = subjects[name] ||= { name, kind: k[0], ctl: k[1], ask: k[3], w: [] }; if (!s.w.some(x => x.f === w.f && x.n === w.n)) s.w.push(w); };
  const flags = (field, op, right, before, inCtor) => {
    const f = []; if (REQUEST.test(right)) f.push('value from the request');
    if (/[+-]/.test(op) || new RegExp('\\b' + field + '\\b\\s*[+-]').test(right)) f.push('read, then write: not atomic by itself');
    if (!inCtor && !new RegExp('(if|switch|while|&&|\\|\\||\\?|Check\\w*\\(|Ensure\\w*\\(|Where\\w*\\()[^;{]*\\b' + field + '\\b', 'i').test(before)) f.push('current value not checked in this method'); return f;
  };
  for (const m of all) {
    if (/Dto\w*\.cs$|\.Contracts\/|Migrations\//.test(m.f)) continue;
    const ls = m.body.split('\n'), start = m.body.search(/\{|=>/); let off = 0;
    ls.forEach((l, i) => {
      const at = off; off += l.length + 1; if (off <= start || /^\s*(\/\/|\*|\[)/.test(l)) return; const code = l.replace(/"(?:\\.|[^"\\])*"/g, '""').replace(/\/\/.*$/, '');
      const add = (recv, field, op, right) => { if (!kindOf(field) || /^\s*(var|const|string|int|decimal|bool|long|double|Guid\??)\s/.test(code) && !recv) return; const upTo = m.body.slice(0, at), o = owner(field, recv, { cls: m.cls, body: m.body, upTo }); if (!o) return; put(`${o}.${low(field)}`, field, { f: m.f, n: m.n + i, t: mask(l).trim().slice(0, 130), by: `${m.cls}.${m.name}`, flags: flags(field, op, right, upTo.slice(upTo.indexOf('{') + 1), false), m }); };
      for (const k of code.matchAll(WRITE)) add(k[1], k[2], k[3], k[4]);
      for (const k of code.matchAll(/SetProperty\(\s*\w+\s*=>\s*\w+\.(\w+)\s*,\s*([^)]*)/g)) add('', k[1], '=', k[2]);
    });
  }
  // a new record gets its first price, owner or role through the constructor: the interesting place is the caller
  const parts = s => { const o = ['']; let d = 0; for (const c of s) { if ('([{<'.includes(c)) d++; else if (')]}>'.includes(c)) d--; if (c === ',' && d <= 0) o.push(''); else o[o.length - 1] += c; } return o.map(x => x.trim()); };
  const inside = (s, at) => { let d = 1, j = at; for (; j < s.length && d && j < at + 2500; j++) { if (s[j] === '(') d++; if (s[j] === ')') d--; } return s.slice(at, j - 1); };
  const ctors = {};
  for (const c of Object.keys(classes)) if (record(c)) for (const z of src) if (classes[c].files.has(z.f)) for (const k of z.text.matchAll(new RegExp('\\b(?:public|internal|protected)\\s+' + c + '\\s*\\(', 'g'))) {
    const at = k.index + k[0].length, params = parts(inside(z.text, at).replace(/\[[^\]]*\]/g, '')).map(q => (q.split('=')[0].match(/(\w+)\s*$/) || [])[1]), body = z.text.slice(at, at + 3000).split(/\n\s*(?:public|private|protected|internal)\s/)[0], sets = [];
    for (const q of body.matchAll(/\b([A-Z]\w*)\s*=(?![=>])\s*([^;]*)|\b(Set[A-Z]\w*)\s*\(([^;]*)/g)) { const field = q[1] || q[3].slice(3), i = params.findIndex(n => n && new RegExp('\\b' + n + '\\b').test(q[2] || q[4] || '')); if (kindOf(field) && i >= 0) sets.push([field, i, params[i]]); }
    if (sets.length) (ctors[c] ||= []).push({ n: params.length, sets });
  }
  for (const m of all) for (const k of m.body.matchAll(/\bnew\s+(\w+)\s*\(/g)) if (ctors[k[1]]) {
    const args = parts(inside(m.body, k.index + k[0].length)), ct = ctors[k[1]].find(q => q.n === args.length) || ctors[k[1]][0], n = m.n + m.body.slice(0, k.index).split('\n').length - 1;
    for (const [field, i, name] of ct.sets) { const a = args.find(q => new RegExp('^' + name + '\\s*:').test(q)) || args[i]; if (a) put(`${k[1]}.${low(field)}`, field, { f: m.f, n, t: mask(`new ${k[1]}(… ${name}: ${a.replace(/^\w+\s*:\s*/, '').replace(/\s+/g, ' ')} …)`).slice(0, 130), by: `${m.cls}.${m.name}`, flags: REQUEST.test(a) ? ['value from the request'] : [], m }); }
  }
  for (const s of Object.values(subjects)) for (const w of s.w) { w.from = w.m ? entries(w.m) : []; delete w.m; }
  // other languages: no call graph, so only the route that holds the line is known
  for (const z of src) {
    if (!SERVER.test(z.f) || CLIENT.test(z.f) || /@angular\/core|from ['"]react|from ['"]vue/.test(z.text)) continue;
    z.lines.forEach((l, i) => { if (/^\s*(\/\/|\*|#)/.test(l) || l.length > 400) return; const from = list.filter(e => e.kind === 'route' && e.f === z.f && i + 1 >= e.n && i + 1 <= e.e), before = from[0] ? z.lines.slice(from[0].n - 1, i).join('\n') : z.lines.slice(Math.max(0, i - 15), i).join('\n');
      for (const k of l.matchAll(/\b(\w+)(?:\.|->)(\w+)\s*(\+\+|--|\+=|-=|=(?![=>]))\s*([^;]*)/g)) if (kindOf(k[2].replace(/_/g, '')) && !/^(self|this|process|config|res|response)$/.test(k[1])) put(`${k[1]}.${k[2]}`, k[2].replace(/_/g, ''), { f: z.f, n: i + 1, t: mask(l).trim().slice(0, 130), by: '', flags: flags(k[2], k[3], k[4], before, false), from });
      for (const k of l.matchAll(/\b(\w+)['"]?\s*(?::|=>)\s*([^,}]*\b(?:req\.(?:body|query|params)|request\.(?:data|json|form|POST))\b[^,}]*)/g)) if (kindOf(k[1].replace(/_/g, ''))) put(`${path.posix.basename(z.f)}:${k[1]}`, k[1].replace(/_/g, ''), { f: z.f, n: i + 1, t: mask(l).trim().slice(0, 130), by: '', flags: ['value from the request'], from }); });
  }
  const SCORE = { balance: 6, money: 5, state: 4, role: 7, counter: 4, owner: 3 };
  for (const s of Object.values(subjects)) { s.weak = s.w.some(w => w.from.some(e => rank[e.p] < 2)); s.score = SCORE[s.kind] + (s.weak ? 10 : 0) + Math.min(4, s.w.length - 1) + (s.w.some(w => w.flags.includes('value from the request')) ? 4 : 0) + (s.w.some(w => /atomic/.test(w.flags.join())) ? 2 : 0); }
  return Object.values(subjects).sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
}

const rowsOf = f => fs.existsSync(f) ? fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim() && !/^#/.test(l)).map(l => l.split('\t').map(x => x.trim())) : [];
function save(data, subjects, short) { fs.mkdirSync(data, { recursive: true }); fs.writeFileSync(path.join(data, 'logic-subjects.tsv'), '#Subject\tKind\tControl\tReview\tWriters\n' + subjects.map(s => [s.name, s.kind, s.ctl, s.weak ? 'must' : 'staff', s.w.map(w => `${short(w.f)}:${w.n}`).join(' ')].join('\t')).join('\n') + '\n'); }

function print(data, subjects, short, limit = 22000, fresh = () => true) {
  const done = new Set(rowsOf(path.join(data, 'logic.tsv')).filter(r => /^ask$/i.test(r[2] || '') || fresh(r[4] || '')).map(r => r[0])), left = subjects.filter(s => !done.has(s.name)), P = []; let size = 0, n = 0; const p = s => { P.push(s); size += s.length + 1; };
  p(`# BUSINESS RULES: ${subjects.length} values that rules depend on, ${subjects.filter(s => s.weak).length} of them can be changed by a visitor or an ordinary customer. Without a decision: ${left.length}.`);
  p('For each one: say the rule in one sentence, read every writer (scan.js read), try to break it, then add one line to data/logic.tsv:\n  Subject  Rule  holds|broken|ask  Severity  Why (file:line)  Control\nThen the flows no single value shows (judge.md, "Logic"), as Subject "flow: <name>".');
  for (const s of left) {
    if (size > limit) break; n++;
    p(`\n### ${s.name} · ${s.kind} · ${s.ctl} · ${s.w.length} writer${s.w.length > 1 ? 's' : ''}\n  ? ${s.ask}`);
    for (const w of s.w.slice(0, 12)) { p(`  ${short(w.f)}:${w.n} ${w.by ? w.by + '  ' : ''}| ${w.t}`); const by = [...new Set(w.from.map(e => `${e.p} ${e.key}`))]; p(`     reached from: ${by.slice(0, 5).join(', ') || 'no entry point found (job, event handler, or a call this scan cannot follow)'}${by.length > 5 ? ` +${by.length - 5}` : ''}${w.flags.length ? `  ! ${w.flags.join('; ')}` : ''}`); }
    if (s.w.length > 12) p(`  +${s.w.length - 12} writers in data/logic-subjects.tsv`);
  }
  p(`\n## ${left.length > n ? `Left: ${left.length - n} values. Write the lines for these, then run it again` : left.length ? 'DONE listing. Write the lines, then the flows' : 'DONE: every value has a decision'}`);
  return P.join('\n');
}
module.exports = { build, save, print, rowsOf };
