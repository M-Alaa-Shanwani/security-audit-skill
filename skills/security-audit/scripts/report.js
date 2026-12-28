#!/usr/bin/env node
// Builds every report from small TSV files, so nobody has to write them by hand.
//   node report.js status <project>            what is still undecided (use it to resume an interrupted run)
//   node report.js before <project> --lang ar  draft.tsv + verdicts.tsv -> before.tsv, report 1, report 3, dashboard, chat summary
//   node report.js after  <project> --lang ar  before.tsv + after-verdicts.tsv + verify.json -> after.tsv, report 2, report 3, dashboard
// verdicts.tsv / after-verdicts.tsv:  ID  Status  Severity  Evidence  Impact  Fix  FixType(CODE|MANUAL|BOTH)  Batch  Confidence(proved|traced|pattern)
// methods-review.tsv (one line per method from scan.js next):  Key  ok|public|fix|ask  Severity  Why (file:line)  Control
// logic.tsv (one line per value from scan.js logic, and per flow):  Subject  Rule  holds|broken|ask  Severity  Why (file:line)  Control
// questions.tsv (what only the owner knows):  Controls  Question  IfYes  IfNo  Answer(empty until the user replies)
// challenge.tsv (one line per Critical/High finding you judged):  ID  Attacker  Route(entry -> file:line)  GuardLookedFor  Gain
// effects.tsv (what a fix changes for people):  Controls  Who  WhatChanges  Step(before deployment, may be empty)
// facts.tsv is written by scan.js: answers of earlier runs
// --out=<data folder> keeps everything outside the project
// manual.tsv (optional extra actions): Priority(today|week|planned)  Action  Finding  Owner  Where  DoneWhen
'use strict';
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const CONTROLS = require('./controls.js'), TX = require('./texts.js'), METHODS = require('./methods.js'), TEAM = require('./team.js'), LIVE = require('./live.js');
const [cmd, proj] = process.argv.slice(2), li = process.argv.indexOf('--lang'), lang = li > 0 ? process.argv[li + 1] : 'ar', ar = lang === 'ar', L = (a, e) => ar ? a : e;
const outArg = process.argv.find(a => a.startsWith('--out=')), ROOT = path.resolve(proj || '.'), D = outArg ? path.resolve(outArg.slice(6)) : path.join(ROOT, 'security-reports', 'data'), OUT = path.dirname(D);
const p = f => path.join(D, f), st = JSON.parse(fs.existsSync(p('state.json')) ? fs.readFileSync(p('state.json'), 'utf8') : '{}');
if (!st.date) { console.error('No scan yet. Run: node scan.js <project>'); process.exit(1); }
const byId = Object.fromEntries(CONTROLS.map(c => [c.id, c])), name = path.basename(ROOT);
const read = f => fs.existsSync(p(f)) ? fs.readFileSync(p(f), 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim() && !/^(ID|Priority|Controls|#)/.test(l)).map(l => l.split('\t').map(x => x.trim())) : [];
const STS = ['PASS', 'PARTIAL', 'FAIL', 'MANUAL', 'N/A'], SEV = ['Critical', 'High', 'Medium', 'Low'];
const LEAK = /(sk-(proj-|ant-)?[A-Za-z0-9_-]{24,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|(Password|Pwd)=[^;*<\s]{4,}|-----BEGIN [A-Z ]*PRIVATE)/;
function verdicts(file) {
  const m = {}, errs = [];
  for (const r of read(file)) {
    const [id, s0, sev, e, imp, fix, type, batch, conf] = r, s = (s0 || '').toUpperCase().replace(/^NA$/, 'N/A');
    if (r.length > 9) errs.push(`${id}: ${r.length} columns, 9 at most; Confidence is the 9th, so a value may be in the wrong place`);
    if (!byId[id]) { errs.push(`unknown ID "${id}"`); continue; } if (!STS.includes(s)) { errs.push(`${id}: bad status "${s0}"`); continue; }
    if (LEAK.test(r.join(' '))) { errs.push(`${id}: contains a secret value; write the location only`); continue; }
    if (['FAIL', 'PARTIAL'].includes(s) && !SEV.includes(sev)) errs.push(`${id}: ${s} needs a severity (${SEV.join('/')})`);
    if (s !== 'MANUAL' && !e) errs.push(`${id}: ${s} needs evidence (file:line)`);
    m[id] = { id, s, sev: ['FAIL', 'PARTIAL'].includes(s) ? sev : '—', e: e || '', imp: imp || '', fix: fix || '', type: (type || '').toUpperCase(), b: batch || '', c: /^(proved|traced|pattern)$/i.test(conf || '') ? conf.toLowerCase() : 'traced' };
  }
  return { m, errs };
}
const row = r => ({ id: r[0], s: r[2], sev: r[3] || '—', e: r[4] || '', imp: r[5] || '', fix: r[6] || '', type: r[7] || '', b: r[8] || '', c: r[9] || 'pattern', k: r[10] || '' });
function enrich(v) { const t = TX.find[v.id]; if (t && ['FAIL', 'PARTIAL'].includes(v.s)) { const x = t[lang] || t.en; v.imp ||= x[0]; v.fix ||= x[1]; v.type ||= t.t; v.b ||= String(t.b || ''); } if (['FAIL', 'PARTIAL'].includes(v.s)) v.type ||= 'CODE'; return v; }
const title = id => ar ? byId[id].ar : byId[id].en;
const cnt = a => a.reduce((m, v) => (m[v.s]++, m), { PASS: 0, PARTIAL: 0, FAIL: 0, MANUAL: 0, 'N/A': 0 }), pct = c => { const d = c.PASS + c.PARTIAL + c.FAIL; return d ? Math.round(c.PASS * 100 / d) : 0; };
const open = a => a.filter(v => ['FAIL', 'PARTIAL'].includes(v.s)).sort((x, y) => SEV.indexOf(x.sev) - SEV.indexOf(y.sev) || (x.s === 'FAIL' ? -1 : 1) - (y.s === 'FAIL' ? -1 : 1)), sevs = a => SEV.map(s => open(a).filter(v => v.sev === s).length);
const cell = s => String(s).replace(/\|/g, '\\|'), save = (f, a) => fs.writeFileSync(p(f), 'ID\tControl\tStatus\tSeverity\tEvidence\tImpact\tFix\tFixType\tBatch\tConfidence\tBasis\n' + a.map(v => [v.id, title(v.id), v.s, v.sev, v.e, v.imp, v.fix, v.type, v.b, v.c || '', v.k || ''].join('\t')).join('\n') + '\n');
const CAT = { AC: ['الصلاحيات', 'Access control'], AU: ['الدخول والجلسات', 'Authentication'], IN: ['الحقن والمدخلات', 'Injection & input'], XS: ['الواجهة', 'Frontend'], CR: ['التشفير', 'Cryptography'], CF: ['الإعدادات', 'Configuration'], RL: ['حدود الاستخدام', 'Resource limits'], FU: ['رفع الملفات', 'File upload'], BL: ['منطق الأعمال والدفع', 'Business logic'], SC: ['المكتبات', 'Supply chain'], LG: ['السجلات', 'Logging'], OP: ['البنية التحتية', 'Infrastructure'] };
const BATCH = { 1: ['الأسرار والتسريبات', 'Secrets and leaks'], 2: ['الدخول والحسابات', 'Login and accounts'], 3: ['الصلاحيات والمدخلات ورفع الملفات', 'Access, input and uploads'], 4: ['الدفع والأسعار والكوبونات', 'Payments, prices, coupons'], 5: ['الواجهة والهيدرز', 'Frontend and headers'], 6: ['المكتبات والتسجيل', 'Packages and logging'] };
const SN = { PASS: L('متطبق', 'Pass'), PARTIAL: L('جزئي', 'Partial'), FAIL: L('مش متطبق', 'Fail'), MANUAL: L('يدوي', 'Manual'), 'N/A': L('لا ينطبق', 'N/A') };
const CONF = { proved: L('مثبتة باختبار أو تشغيل', 'proved by a test or a run'), traced: L('متأكدين من قراية الكود، من غير تشغيل', 'traced by reading the code, not run'), pattern: L('الماسح لقاها بنمط في الكود', 'found by a scanner pattern') };
// what a PASS rests on: a test that ran, code that was really read (scan.js logs every line it shows), or only a pattern
const BASIS = { tested: L('مختبر', 'tested'), read: L('الملف اتقرا كامل', 'read in full'), lines: L('السطور دي بس اتقرت', 'cited lines read'), pattern: L('نمط بس', 'pattern only') };
const reads = METHODS.readLog(D), TRACE = ['access', 'auth', 'money', 'upload'], SERIOUS = [...TRACE, 'input'], CITE = /((?:[\w.@-]+\/)*[\w.@-]+\.(?:csproj|cshtml|cs|tsx?|jsx?|mjs|vue|html|liquid|json|ya?ml|config|conf|py|php|java))(?![A-Za-z0-9])(?::(\d+)(?:-(\d+))?)?/g;
let tree = null; const texts = {};
function find(ref) {
  tree ??= METHODS.projectFiles(ROOT);
  return tree.filter(f => ('/' + f).endsWith('/' + ref));
}
const textOf = f => texts[f] ??= fs.existsSync(path.join(ROOT, f)) ? fs.readFileSync(path.join(ROOT, f), 'utf8').replace(/^\uFEFF/, '') : '';
let liveOk;
function basis(v) {
  if (v.c === 'proved' && /\blive\.tsv\b/.test(v.e) && (liveOk ??= LIVE.current(ROOT, D))) return 'tested';
  const refs = [...v.e.matchAll(CITE)].map(m => ({ hit: find(m[1]), a: +m[2] || 0, b: +m[3] || +m[2] || 0 }));
  if (v.c === 'proved' && refs.some(r => r.hit.some(f => /(^|\/)(tests?|e2e|specs?|__tests__)\/|\.(spec|test)\.[a-z]+$|Tests?\.\w+$|\.Tests?\//i.test(f)))) return 'tested';
  const own = refs.filter(r => r.a); if (!own.length) return 'pattern';
  const full = f => { const t = textOf(f); return !!t && t.split(/\r?\n/).every((l, i) => METHODS.boring(l) || reads.seen(f, t, i + 1)); };
  if (!own.every(r => r.hit.some(f => { const t = textOf(f); if (!t || r.b > t.split(/\r?\n/).length) return false; for (let i = r.a; i <= r.b; i++) if (!reads.seen(f, t, i)) return false; return true; }))) return 'pattern';
  return own.every(r => r.hit.some(full)) ? 'read' : 'lines';
}
const basisCount = a => { const n = {}; for (const v of a) if (v.s === 'PASS') n[v.k || 'pattern'] = (n[v.k || 'pattern'] || 0) + 1; return Object.keys(BASIS).filter(k => n[k]).map(k => `${BASIS[k]} ${n[k]}`).join(' · '); };
// how much of the compliance number somebody really checked
const firm = a => { const c = cnt(a), d = c.PASS + c.PARTIAL + c.FAIL; return d ? Math.round(a.filter(v => v.s === 'PASS' && v.k && v.k !== 'pattern').length * 100 / d) : 0; };
const shownStatus = v => SN[v.s] + (v.s === 'PASS' ? ` (${BASIS[v.k] || BASIS.pattern})` : '');

// the method review: every reachable method needs a decision, and a hole in a method may not sit under a control marked PASS
function methodReview(final) {
  const list = read('methods.tsv'); if (!list.length) return { md: L('المراجعة دي مابصتش على كل method لوحدها. شغّل `full` أو `deep` عشان تتعمل.', 'Methods were not reviewed one by one in this run. Use `deep` or `full` for that.') + '\n', errs: [], gone: [], line: '' };
  const known = Object.fromEntries(list.map(r => [r[0], r])), rows = read('methods-review.tsv'), errs = [], gone = [], got = {}; let shown = []; try { shown = JSON.parse(fs.readFileSync(p('shown.json'), 'utf8')); } catch { /* nothing shown yet */ } shown = new Set(shown);
  for (const [key, d0, sev, why, ctl] of rows) {
    const d = (d0 || '').toLowerCase(); if (!known[key]) { gone.push(key); continue; }
    if (!['ok', 'public', 'fix', 'ask'].includes(d)) { errs.push(`methods-review ${key}: decision must be ok, public, fix or ask`); continue; }
    if (!why) errs.push(`methods-review ${key}: say why`); if (LEAK.test([sev, why].join(' '))) { errs.push(`methods-review ${key}: contains a secret value; write the location only`); continue; }
    if (d === 'fix') { if (!SEV.includes(sev)) errs.push(`methods-review ${key}: fix needs a severity`); if (!/\.\w+:\d+/.test(why || '')) errs.push(`methods-review ${key}: fix needs file:line`); if (!byId[ctl]) errs.push(`methods-review ${key}: fix needs a control ID in the last column`); else if (final && ['PASS', 'N/A'].includes((final.find(v => v.id === ctl) || {}).s)) errs.push(`${ctl} is marked ${final.find(v => v.id === ctl).s}, but methods-review reports a hole under it (${key}). ${ctl} = ${byId[ctl].en}`); }
    got[key] = { key, d, sev, why: why || '', ctl: ctl || '', p: known[key][1] };
  }
  const must = list.filter(r => r[5] === 'read'), un = must.filter(r => !got[r[0]] || !shown.has(r[0])), a = Object.values(got).filter(r => !un.some(u => u[0] === r.key)), of = d => a.filter(r => r.d === d), fix = of('fix').sort((x, y) => SEV.indexOf(x.sev) - SEV.indexOf(y.sev));
  const line = L(`الـ methods: ${list.length} ممكن يتوصلها · ${a.length} اتقرت · ${fix.length} محتاجة إصلاح · ${of('ask').length} سؤال ليكم · ${un.length} مااتراجعتش`, `Methods: ${list.length} reachable · ${a.length} read · ${fix.length} to fix · ${of('ask').length} to ask · ${un.length} not reviewed`);
  const table = (h, q, f) => q.length ? `\n${h}\n\n${q.map(f).join('\n')}\n` : '';
  const md = `${line}\n\n${L(`${list.length - must.length} method عليها صلاحية باسمها ومفيش فيها حاجة غريبة، فاتقررت بالنمط من غير قراية.`, `${list.length - must.length} methods carry a named permission and nothing odd, so they were decided by pattern, not read.`)}\n`
    + (fix.length ? `\n### ${L('محتاجة إصلاح', 'To fix')}\n\n| ${L('الـ method | الحماية الحالية | الخطورة | السبب | المعيار', 'Method | Protection now | Severity | Why | Control')} |\n|---|---|---|---|---|\n` + fix.map(r => `| ${r.key} | ${r.p} | ${r.sev} | ${cell(r.why)} | ${r.ctl} |`).join('\n') + '\n' : '')
    + table('### ' + L('محتاجين ردكم', 'Questions for you'), of('ask'), r => `- ${r.key}: ${r.why}`)
    + (of('public').length ? `\n<details><summary>${L('مفتوحة عن قصد', 'Open on purpose')} (${of('public').length})</summary>\n\n${of('public').map(r => `- ${r.key}: ${r.why}`).join('\n')}\n\n</details>\n` : '')
    + (un.length ? `\n**${L('مااتراجعتش', 'Not reviewed')} (${un.length}):** ${un.slice(0, 60).map(r => r[0]).join(', ')}${un.length > 60 ? ` +${un.length - 60}` : ''}\n` : '');
  return { md, errs, gone, line, unread: un.length };
}
// business rules: a value that customers can reach needs a stated rule and a decision; a broken rule may not sit under a PASS
function logicReview(final) {
  const list = read('logic-subjects.tsv'), known = Object.fromEntries(list.map(r => [r[0], r])), errs = [], got = {};
  for (const [name, rule, d0, sev, why, ctl] of read('logic.tsv')) {
    const d = (d0 || '').toLowerCase(), flow = /^flow:/i.test(name), at = 'logic ' + name; if (!flow && !known[name]) continue; // the value is gone from the code
    if (LEAK.test([rule, why].join(' '))) { errs.push(`${at}: contains a secret value; write the location only`); continue; }
    if (!['holds', 'broken', 'ask'].includes(d)) { errs.push(`${at}: decision must be holds, broken or ask`); continue; }
    if (!rule) errs.push(`${at}: say the rule in one sentence`); if (!why) errs.push(`${at}: say why`);
    if (d !== 'ask' && !/\.\w+:\d+/.test(why || '')) errs.push(`${at}: ${d} needs file:line`);
    if (d === 'broken') { if (!SEV.includes(sev)) errs.push(`${at}: broken needs a severity`); if (/\.\w+:\d+/.test(why || '') && basis({ e: why, c: 'traced' }) === 'pattern') errs.push(`${at}: the cited lines were not read in their present version; read them again, then confirm or change the decision`); const v = byId[ctl] && (final || []).find(z => z.id === ctl); if (!byId[ctl]) errs.push(`${at}: broken needs a control ID in the last column`); else if (v && ['PASS', 'N/A'].includes(v.s)) errs.push(`${ctl} is marked ${v.s}, but logic.tsv reports a broken rule under it (${name})`); }
    // "holds" counts only when the cited code was really read, in its present version
    got[name] = { name, rule: rule || '', d, sev, why: why || '', ctl: ctl || (known[name] || [])[2] || '', unread: d === 'holds' && basis({ e: why || '', c: 'traced' }) === 'pattern' };
  }
  const must = list.filter(r => r[3] === 'must'), a = Object.values(got).filter(r => !r.unread), un = must.filter(r => !got[r[0]] || got[r[0]].unread), of = d => a.filter(r => r.d === d), flows = a.filter(r => /^flow:/i.test(r.name)).length;
  for (const v of final || []) if (v.s === 'PASS' && /^BL-/.test(v.id)) { const u = un.filter(r => r[2] === v.id); if (u.length) errs.push(`${v.id} is marked PASS, but these values have no rule with read code in logic.tsv: ${u.slice(0, 6).map(r => r[0]).join(', ')}${u.length > 6 ? ` +${u.length - 6}` : ''} (scan.js logic P)`); }
  if (!list.length && !a.length) return { md: L('مفيش قيم عليها قواعد عمل اتعرف عليها الماسح، ومفيش مسارات اتكتبت.', 'The scanner recognised no values with business rules, and no flows were written down.') + '\n', errs, line: '' };
  const line = L(`منطق العمل: ${must.length} قيمة يقدر يوصلها زائر أو عميل · ${of('holds').length} قاعدة سليمة · ${of('broken').length} مكسورة · ${of('ask').length} سؤال ليكم · ${un.length} مااتراجعتش · ${flows} مسار اتراجع`, `Business rules: ${must.length} values within reach of visitors or customers · ${of('holds').length} rules hold · ${of('broken').length} broken · ${of('ask').length} to ask · ${un.length} not reviewed · ${flows} flows reviewed`);
  const tab = (h, q) => q.length ? `\n### ${h}\n\n| ${L('القيمة أو المسار | القاعدة | الخطورة | السبب | المعيار', 'Value or flow | Rule | Severity | Why | Control')} |\n|---|---|---|---|---|\n` + q.map(r => `| ${cell(r.name)} | ${cell(r.rule)} | ${r.d === 'broken' ? r.sev : '—'} | ${cell(r.why)} | ${r.ctl} |`).join('\n') + '\n' : '';
  return { errs, line, md: line + '\n' + tab(L('قواعد مكسورة', 'Broken rules'), of('broken').sort((x, y) => SEV.indexOf(x.sev) - SEV.indexOf(y.sev))) + tab(L('محتاجين ردكم', 'Questions for you'), of('ask')) + tab(L('قواعد سليمة', 'Rules that hold'), of('holds')) + (un.length ? `\n**${L('مااتراجعتش', 'Not reviewed')} (${un.length}):** ${un.slice(0, 40).map(r => r[0]).join(', ')}${un.length > 40 ? ` +${un.length - 40}` : ''}\n` : '') };
}
// a fix that may lock out staff, an app or a partner waits for the owner's answer
const questions = () => read('questions.tsv').filter(r => r[1]).map(r => ({ ids: (r[0] || '').match(/[A-Z]{2}-\d\d/g) || [], q: r[1], yes: r[2] || '', no: r[3] || '', a: r[4] || (read('facts.tsv').find(f => f[1] === r[1]) || [])[2] || '' }));
const waiting = () => questions().filter(q => !q.a);
const askList = qs => qs.map((q, i) => `${i + 1}. ${q.q} (${q.ids.join(', ')})${q.yes ? `\n   - ${L('لو آه', 'If yes')}: ${q.yes}` : ''}${q.no ? `\n   - ${L('لو لأ', 'If no')}: ${q.no}` : ''}${q.a ? `\n   - ${L('الرد', 'Answer')}: ${q.a}` : ''}`).join('\n');
const TOPIC_BATCH = { secrets: 1, auth: 2, access: 3, input: 3, upload: 3, money: 4, web: 5, data: 5, supply: 6 };

// an exposed secret or open database stays a job for people after the code is fixed
const ABSENT = ['IN-01', 'IN-03', 'IN-04', 'IN-05', 'IN-06', 'IN-09', 'IN-12', 'AU-14'];
const STICKY = ['CF-01', 'CF-09', 'XS-04', 'OP-02', 'AU-12'];
function manual(a, before) {
  const pr = ['today', 'week', 'planned'], rows = [];
  const extra = read('manual.tsv').filter(r => r.length >= 2), told = new Set(extra.flatMap(r => (r[2] || '').match(/[A-Z]{2}-\d\d/g) || []));
  for (const v0 of a) { if (v0.id === 'CF-07') continue; const was = before && STICKY.includes(v0.id) && before.find(x => x.id === v0.id), v = was && ['FAIL', 'PARTIAL'].includes(was.s) ? { ...v0, s: was.s, e: was.e } : v0; const t0 = TX.act[v.id], t = v.s === 'FAIL' && t0 && t0.fail ? { ...t0.fail, when: ['FAIL'] } : t0; if (v.s === 'MANUAL' && v.fix && !/Not reviewed/.test(v.e)) { if (!told.has(v.id)) rows.push(['week', v.fix, v.id, 'Dev', v.e, '']); } else if (t && t.when.includes(v.s)) { const x = t[lang] || t.en; rows.push([t.p, x[0], v.id, t.o, x[1], x[2]]); } else if (v.s !== 'PASS' && ['MANUAL', 'BOTH'].includes(v.type) && v.fix && !told.has(v.id)) rows.push([v.sev === 'Critical' ? 'today' : v.sev === 'High' ? 'week' : 'planned', v.fix, v.id, 'Dev', v.e, L('المعيار يبقى متطبق في الفحص الجاي', 'The control passes in the next audit')]); }
  rows.push(...extra);
  const skipped = a.filter(v => v.s === 'MANUAL' && /Not reviewed/.test(v.e)); if (skipped.length) rows.push(['planned', L('جولة فحص للمعايير اللي مااتراجعتش', 'Review the controls not covered in this pass'), skipped.map(v => v.id).join(', '), 'Dev', '/security-audit', '']);
  rows.sort((x, y) => pr.indexOf(x[0]) - pr.indexOf(y[0])); fs.writeFileSync(p('manual-all.tsv'), rows.map(r => r.join('\t')).join('\n') + '\n');
  const T = { today: L('النهارده', 'Today'), week: L('الأسبوع ده', 'This week'), planned: L('مخطط ليها', 'Planned') };
  let s = `# ${L('إجراءات لازم تتعمل بإيد الفريق', 'Actions for the team')} — ${name}\n\n${L('دي حاجات مايحلهاش تعديل الكود.', 'Code changes cannot do these.')}\n`;
  for (const k of pr) { const q = rows.filter(r => r[0] === k); if (q.length) s += `\n## ${T[k]}\n\n| ${L('الإجراء | المعيار | المسؤول | فين | يخلص إمتى', 'Action | Control | Owner | Where | Done when')} |\n|---|---|---|---|---|\n` + q.map(r => `| ${[1, 2, 3, 4, 5].map(i => cell(r[i] || '')).join(' | ')} |`).join('\n') + '\n'; }
  fs.writeFileSync(path.join(OUT, `${st.date}-3-manual-actions.md`), s); return rows;
}
function catTable(a, b) { return `| ${L('الفئة', 'Category')} | ${b ? L('قبل | بعد', 'Before | After') : L('الالتزام', 'Compliance')} | ${L('مفتوح', 'Open')} |\n|---|${b ? '---|' : ''}---|---|\n` + Object.keys(CAT).map(k => { const f = z => { const c = cnt(z.filter(v => v.id.startsWith(k))); return c.PASS + c.PARTIAL + c.FAIL ? pct(c) + '%' : '—'; }, now = b || a; return `| ${k} ${CAT[k][ar ? 0 : 1]} | ${b ? f(a) + ' | ' + f(b) : f(a)} | ${open(now).filter(v => v.id.startsWith(k)).length} |`; }).join('\n'); }
const proof = () => Object.fromEntries(read('challenge.tsv').map(x => [x[0], x]));
// a serious finding must survive one honest attempt to knock it down
function unchallenged() {
  const C = proof(), out = [];
  for (const x of Object.values(C)) if (LEAK.test(x.join(' '))) out.push(`challenge ${x[0]}: contains a secret value; write the location only`);
  for (const v of Object.values(V)) if (['FAIL', 'PARTIAL'].includes(v.s) && ['Critical', 'High'].includes(v.sev) && v.type !== 'MANUAL' && SERIOUS.includes(byId[v.id].topic)) { const x = C[v.id]; if (!x || x.length < 5 || x.slice(1, 5).some(z => !z)) out.push(`${v.id}: a ${v.sev} finding needs a line in challenge.tsv: ID  Attacker  Route  GuardLookedFor  Gain. If you cannot fill one of them, lower the severity or drop the finding`); else if (!/\.\w+:\d+/.test(x[2])) out.push(`${v.id}: the route in challenge.tsv needs file:line`); }
  return out;
}
// an independent checker who refutes a finding is not overruled in silence; a lower severity from the checker wins
const vote = (v, C) => TEAM.votes(ROOT, D, v.id, v.e, (C[v.id] || [])[2]);
function independent(list) {
  const C = proof(), out = [];
  for (const v of list) if (['FAIL', 'PARTIAL'].includes(v.s) && SERIOUS.includes(byId[v.id].topic)) { const r = vote(v, C); if (r.refuted > r.stands) out.push(`${v.id}: ${r.refuted > 1 ? 'two independent checkers refuted it' : 'an independent checker refuted it'} (${r.why}). Read that line, then change the verdict in verdicts.tsv${r.refuted > 1 ? '' : ', or run "team.js claims" for a second checker'}`); else if (r.stands && SEV.indexOf(r.sev) > SEV.indexOf(v.sev)) v.sev = r.sev; }
  return out;
}
const effects = () => read('effects.tsv').filter(x => x[2]).map(x => ({ ids: (x[0] || '').match(/[A-Z]{2}-\d\d/g) || [], who: x[1] || '', what: x[2], step: x[3] || '' }));
function findings(a) { const C = proof(), chk = v => { const r = vote(v, C), n = r.stands + r.refuted + r.unsure; return n ? `- **${L('مراجعة مستقلة', 'Independent check')}:** ${[[r.stands, L('أكدها', 'confirmed')], [r.refuted, L('نفاها', 'refuted')], [r.unsure, L('مش متأكد', 'unsure')]].filter(x => x[0]).map(x => `${x[0]} ${x[1]}`).join(', ')}\n` : ''; }; return open(a).map(v => `### [${v.sev}] ${v.id} — ${title(v.id)} (${SN[v.s]})\n- **${L('فين', 'Where')}:** ${v.e}\n${C[v.id] && C[v.id][1] ? `- **${L('مين يقدر يعملها', 'Who can do it')}:** ${C[v.id][1]}${C[v.id][4] ? ` — ${C[v.id][4]}` : ''}\n` : ''}${v.imp ? `- **${L('الأثر', 'Impact')}:** ${v.imp}\n` : ''}- **${L('درجة التأكد', 'Confidence')}:** ${CONF[v.c] || CONF.pattern}\n${chk(v)}${v.fix ? `- **${L('الحل', 'Fix')}:** ${v.fix} (${v.type}${v.b ? `, ${L('دفعة', 'batch')} ${v.b}` : ''})\n` : ''}`).join('\n'); }
// the same findings for GitHub code scanning, IDE viewers and other tools
function sarif(a) {
  const LV = { Critical: 'error', High: 'error', Medium: 'warning', Low: 'note' }, NUM = { Critical: '9.5', High: '8.0', Medium: '5.5', Low: '2.0' }, o = open(a);
  const places = v => [...v.e.matchAll(CITE)].flatMap(m => { const h = find(m[1]); return h.length === 1 ? [{ physicalLocation: { artifactLocation: { uri: encodeURI(h[0]) }, ...(+m[2] ? { region: { startLine: +m[2] } } : {}) } }] : []; });
  const log = { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'security-audit', rules: o.map(v => ({ id: v.id, shortDescription: { text: title(v.id) }, properties: { 'security-severity': NUM[v.sev] || '2.0', tags: ['security'] } })) } }, results: o.map(v => ({ ruleId: v.id, level: LV[v.sev] || 'note', message: { text: [title(v.id), v.imp, v.fix].filter(Boolean).join('. ') }, locations: places(v).slice(0, 1), relatedLocations: places(v).slice(1, 10) })) }] };
  fs.writeFileSync(p('findings.sarif'), JSON.stringify(log, null, 1));
}
function dash(b, a) { sarif(a || b); const args = [path.join(__dirname, 'render-dashboard.js'), '--before', p('before.tsv'), ...(a ? ['--after', p('after.tsv')] : []), '--manual', p('manual-all.tsv'), '--project', name, '--lang', lang, '--date', st.date, '--meta', `${st.branch} @ ${st.head} · ${st.stack}`, '--out', path.join(OUT, `${st.date}-dashboard.html`)]; const r = spawnSync(process.execPath, args, { encoding: 'utf8' }); if (r.status) console.error(r.stderr); }
const files = n => [`${st.date}-dashboard.html`, `${st.date}-${n}.md`, `${st.date}-3-manual-actions.md`].map(f => '- ' + path.join(OUT, f)).join('\n');

const { m: V, errs } = verdicts('verdicts.tsv'), draft = Object.fromEntries(read('draft.tsv').map(r => [r[0], row(r)]));
const missing = CONTROLS.filter(c => !V[c.id] && !draft[c.id]).map(c => c.id);

if (cmd === 'status') {
  const phase = fs.existsSync(p('after.tsv')) ? 'after report written (remaining batches can still be fixed)' : fs.existsSync(p('before.tsv')) ? 'before report done; fixing not finished' : missing.length ? 'judging' : 'ready for: report.js before';
  const now = spawnSync('git', [...require('./git.js').SAFE, '-C', ROOT, 'branch', '--show-current'], { encoding: 'utf8' }).stdout.trim();
  console.log(`run ${st.date} · audited ${st.branch}@${st.head} · now on ${now || '-'} · phase: ${phase}\nundecided (${missing.length}): ${missing.join(' ') || '-'}`);
  if (waiting().length) console.log(`waiting for the user's answer, do not fix these controls yet:\n${askList(waiting())}`);
  if (st.commit && fs.existsSync(p('before.tsv'))) { const r = spawnSync('git', [...require('./git.js').SAFE, '-C', ROOT, 'diff', '--name-only', st.commit], { encoding: 'utf8' }), ch = new Set((r.stdout || '').split('\n').filter(Boolean).map(f => path.posix.basename(f))), src = fs.existsSync(p('after.tsv')) ? 'after.tsv' : 'before.tsv', old = open(read(src).map(row)).filter(v => [...v.e.matchAll(CITE)].some(m => ch.has(path.posix.basename(m[1])))).map(v => v.id);
    if (r.status) console.log('the audited commit is not in this git history: scan again before fixing'); else if (old.length) console.log(`code changed since the audit under these open findings, read it again before fixing: ${old.join(' ')}`); }
  if (missing.length && fs.existsSync(p('before.tsv'))) console.log('(those are marked "Not reviewed" in the report)');
  if (fs.existsSync(p('before.tsv'))) { const b = read('before.tsv').map(row), a = verdicts('after-verdicts.tsv').m; console.log('open and not re-checked yet: ' + (open(b).filter(v => v.type !== 'MANUAL' && !a[v.id]).map(v => `${v.id}(b${v.b})`).join(' ') || '-')); const part = open(b.map(v => a[v.id] ? { ...v, ...a[v.id], b: a[v.id].b || v.b } : null).filter(Boolean)); if (part.length) console.log('worked on but still open: ' + part.map(v => `${v.id}(${v.s})`).join(' ')); }
  process.exit(0);
}
if (cmd === 'before') {
  const notRead = [];
  for (const v of Object.values(V)) if (v.s === 'PASS' && TRACE.includes(byId[v.id].topic) && basis(v) === 'pattern') { notRead.push(v.id); V[v.id] = { ...v, s: 'MANUAL', e: `Not reviewed: PASS was claimed from ${v.e || 'no location'}, but that code was not read in this run and no test was named` }; }
  errs.push(...unchallenged(), ...independent(CONTROLS.map(c => V[c.id] || draft[c.id]).filter(Boolean))); if (errs.length) { console.error('Fix verdicts.tsv first:\n- ' + errs.join('\n- ')); process.exit(2); }
  if (missing.length && !process.argv.includes('--allow-missing')) { console.error(`Still undecided (${missing.length}): ${missing.join(' ')}\nAdd them to verdicts.tsv, or pass --allow-missing to mark them "Not reviewed in this pass".`); process.exit(2); }
  const all = CONTROLS.map(c => enrich(V[c.id] || draft[c.id] || { id: c.id, s: 'MANUAL', sev: '—', e: 'Not reviewed in this pass', imp: '', fix: '', type: '', b: '' }));
  for (const v of all) if (['FAIL', 'PARTIAL'].includes(v.s) && v.type !== 'MANUAL' && !v.b) v.b = String(TOPIC_BATCH[byId[v.id].topic] || 6);
  // "no match" is no proof while there is code that nobody read: the dangerous call may be spelled in a way the pattern does not know
  if (st.reachable) { const gap = methodReview().unread; if (gap !== 0) for (const v of all) if (ABSENT.includes(v.id) && v.s === 'PASS' && !V[v.id] && !String(v.e).match(CITE)) Object.assign(v, { s: 'MANUAL', e: `Not reviewed: no known pattern found (${v.e}), but ${gap === undefined ? 'the methods were' : gap + ' methods were'} not read` }); }
  for (const v of all) v.k = v.s === 'PASS' ? basis(v) : '';
  const mr = methodReview(all), lr = logicReview(all); if (mr.errs.length || lr.errs.length) { console.error('Fix methods-review.tsv, logic.tsv or verdicts.tsv first:\n- ' + [...mr.errs, ...lr.errs].join('\n- ')); process.exit(2); }
  save('before.tsv', all); const c = cnt(all), s = sevs(all), top = open(all), man = manual(all), code = top.filter(v => v.type !== 'MANUAL');
  const batches = Object.keys(BATCH).map(b => [b, code.filter(v => v.b === b)]).filter(x => x[1].length);
  const plan = `| ${L('الدفعة | المحتوى | المعايير', 'Batch | Content | Controls')} |\n|---|---|---|\n` + batches.map(([b, v]) => `| ${b} | ${BATCH[b][ar ? 0 : 1]} | ${v.map(z => z.id).join(', ')} |`).join('\n');
  const skipped = all.filter(v => /Not reviewed/.test(v.e)).length;
  const sum = `**${L('الالتزام', 'Compliance')}: ${pct(c)}%** — ${STS.map(z => `${SN[z]} ${c[z]}`).join(' · ')}\n${L('المتأكدين منه باختبار أو بقراية الكود', 'Confirmed by a test or by reading')}: ${firm(all)}%\n${L('الثغرات المفتوحة', 'Open findings')}: ${SEV.map((z, i) => `${z} ${s[i]}`).join(' · ')}${c.PASS ? `\n${L('المتطبق اتحكم عليه بناءً على', 'What the passes rest on')}: ${basisCount(all)}` : ''}${mr.line ? '\n' + mr.line : ''}${lr.line ? '\n' + lr.line : ''}`;
  fs.writeFileSync(path.join(OUT, `${st.date}-1-before.md`), `# ${L('تقرير الأمان: قبل الإصلاح', 'Security report: before')} — ${name}\n\n${st.date} · ${st.branch} @ ${st.head}${st.dirty ? ` (+${st.dirty} ${L('ملف غير محفوظ في git', 'uncommitted files')})` : ''} · ${st.stack}\n\n${sum}\n\n${L('النسبة = المتطبق ÷ (المتطبق + الجزئي + مش متطبق). اليدوي وما لا ينطبق بره الحساب.', 'Compliance = pass / (pass + partial + fail). Manual and N/A are excluded.')}${skipped ? `\n\n**${L('مااتراجعش في الجولة دي', 'Not reviewed in this pass')}: ${skipped}**` : ''}\n\n## ${L('حسب الفئة', 'By category')}\n\n${catTable(all)}\n\n## ${L('الثغرات', 'Findings')}\n\n${findings(all)}\n## ${L('مراجعة الـ methods', 'Method review')}\n\n${mr.md}\n## ${L('مراجعة منطق العمل', 'Business rules')}\n\n${lr.md}\n${questions().length ? `## ${L('أسئلة قبل الإصلاح', 'Questions before fixing')}\n\n${askList(questions())}\n\n` : ''}## ${L('خطة الإصلاح (لسه متنفذتش)', 'Fix plan (nothing applied yet)')}\n\n${plan}\n\n## ${L('كل المعايير', 'All controls')}\n\n| ID | ${L('المعيار | الحالة | الخطورة | الدليل', 'Control | Status | Severity | Evidence')} |\n|---|---|---|---|---|\n${all.map(v => `| ${v.id} | ${title(v.id)} | ${shownStatus(v)} | ${v.sev} | ${cell(v.e)} |`).join('\n')}\n\n${L('جرد الـ endpoints', 'Endpoint inventory')}: \`data/endpoints.txt\` · ${L('المكتبات', 'Packages')}: \`data/packages.tsv\`\n`);
  dash(all); st.done = true; st.phase = 'before'; fs.writeFileSync(p('state.json'), JSON.stringify(st, null, 1));
  if (mr.gone.length) console.log(`(ignored in methods-review.tsv, no such method now: ${mr.gone.slice(0, 10).join(', ')})\n`);
  if (notRead.length) console.log(`⚠ PASS not accepted, the cited code was never read and no test proves it: ${notRead.join(', ')}. Read it with "scan.js read P file:from-to", then run this again.\n`);
  console.log(`${sum}\n\n**${L('أخطر المشاكل', 'Top risks')}:**\n${top.slice(0, 5).map((v, i) => `${i + 1}. ${v.id} (${v.sev}): ${v.imp || title(v.id) + ' — ' + SN[v.s]}`).join('\n')}\n\n**${L('على الفريق النهارده', 'For the team today')}:**\n${man.filter(r => r[0] === 'today').slice(0, 4).map(r => `- ${r[1]} (${r[3]})`).join('\n') || '-'}\n\n${plan}\n\n${waiting().length ? `**${L('محتاج ردك قبل الإصلاح', 'Your answer is needed before fixing')}:**\n${askList(waiting())}\n\n` : ''}${skipped ? L(`مااتراجعش: ${skipped} معيار\n\n`, `Not reviewed: ${skipped} controls\n\n`) : ''}${files('1-before')}`);
  process.exit(0);
}
if (cmd === 'after') {
  const b = read('before.tsv').map(row); if (!b.length) { console.error('No before.tsv: run "report.js before" first'); process.exit(1); }
  const { m: A, errs: e2 } = verdicts('after-verdicts.tsv'); for (const q of waiting()) for (const id of q.ids) if (A[id] && A[id].s === 'PASS') e2.push(`${id}: marked fixed, but the user has not answered: ${q.q}`); 
  const fx = effects(), told = new Set(fx.flatMap(x => x.ids)); for (const v of b) if (['FAIL', 'PARTIAL'].includes(v.s) && v.type !== 'MANUAL' && A[v.id] && A[v.id].s === 'PASS' && SERIOUS.includes(byId[v.id].topic) && !told.has(v.id)) e2.push(`${v.id}: say in effects.tsv what this fix changes for people: Controls  Who  WhatChanges  Step ("nobody" and "only the attacker is refused" is a fine answer when you checked the callers)`);
  const fixed = b.filter(v => ['FAIL', 'PARTIAL'].includes(v.s) && v.type !== 'MANUAL' && A[v.id] && A[v.id].s === 'PASS'), seenBy = TEAM.fixChecks(ROOT, D), okd = fixed.filter(v => (seenBy[v.id] || {}).d === 'closed' && /\.\w+:\d+/.test(seenBy[v.id].why));
  for (const v of fixed) if (seenBy[v.id] && seenBy[v.id].d !== 'closed') e2.push(`${v.id}: the independent reviewer says "${seenBy[v.id].d}" (${seenBy[v.id].why}). Fix it and run "team.js patch" again, or mark it PARTIAL`);
  if (e2.length) { console.error('Fix after-verdicts.tsv first:\n- ' + e2.join('\n- ')); process.exit(2); }
  const chk = fs.existsSync(p('verify.json')) ? JSON.parse(fs.readFileSync(p('verify.json'), 'utf8')) : {}, refused = [];
  const all = b.map(v => { const mach = chk[v.id], a = A[v.id]; let n = a ? { ...v, ...a, imp: a.imp || v.imp, fix: a.fix || v.fix, type: a.type || v.type, b: a.b || v.b } : { ...v };
    if (a && a.s === 'PASS' && v.s !== 'PASS' && mach && ['FAIL', 'PARTIAL'].includes(mach.s)) { refused.push(v.id); n = { ...v, s: mach.s, sev: mach.sev, e: mach.e }; }     // a claim never beats the re-run check
    else if (!a && mach && mach.s === 'PASS' && ['FAIL', 'PARTIAL'].includes(v.s)) n = { ...v, s: 'PASS', sev: '—', e: mach.e, c: 'pattern' };
    n.k = n.s !== 'PASS' ? '' : v.s === 'PASS' && !a ? v.k : basis(n); return n; });
  save('after.tsv', all); const man = manual(all, b), cb = cnt(b), ca = cnt(all), sb = sevs(b), sa = sevs(all), chg = all.filter((v, i) => v.s !== b[i].s), old = Object.fromEntries(b.map(v => [v.id, v]));
  const g = (...x) => spawnSync('git', [...require('./git.js').SAFE, '-C', ROOT, ...x], { encoding: 'utf8' }).stdout.trim(), base = st.base || st.commit, commits = base ? g('log', '--oneline', `${base}..HEAD`) : '', stat = base ? g('diff', '--shortstat', base, '--', '.', ':!security-reports') : '';
  const notes = fs.existsSync(p('after-notes.md')) ? '\n' + fs.readFileSync(p('after-notes.md'), 'utf8').trim() + '\n' : '';
  const sum = `| | ${L('قبل | بعد', 'Before | After')} |\n|---|---|---|\n| ${L('الالتزام', 'Compliance')} | ${pct(cb)}% | **${pct(ca)}%** |\n| ${L('المتأكدين منه باختبار أو بقراية الكود', 'Confirmed by a test or by reading')} | ${firm(b)}% | ${firm(all)}% |\n| Critical | ${sb[0]} | ${sa[0]} |\n| High | ${sb[1]} | ${sa[1]} |\n| Medium | ${sb[2]} | ${sa[2]} |\n| Low | ${sb[3]} | ${sa[3]} |`;
  const second = fixed.length ? L(`الإصلاحات اللي راجعها طرف مستقل: ${okd.length} من ${fixed.length}`, `Fixes checked independently: ${okd.length} of ${fixed.length}`) + '\n\n' : '';
  const felt = fx.length ? `**${L('إيه اللي هيتغير على الناس', 'What changes for people')}:**\n${fx.map(x => `- ${x.who}: ${x.what} (${x.ids.join(', ')})${x.step ? ` — ${L('قبل النشر', 'before deployment')}: ${x.step}` : ''}`).join('\n')}\n` : '';
  const left = open(all), unproved = chg.filter(v => v.s === 'PASS' && v.k === 'pattern' && TRACE.includes(byId[v.id].topic)).map(v => v.id);
  fs.writeFileSync(path.join(OUT, `${st.date}-2-after.md`), `# ${L('تقرير الأمان: بعد الإصلاح', 'Security report: after')} — ${name}\n\n${L('الفرع', 'Branch')}: ${g('branch', '--show-current')} @ ${g('rev-parse', '--short', 'HEAD')} · ${stat}\n\n${sum}\n\n${second}**${L('التعديلات مابتحميش الموقع غير بعد النشر.', 'Nothing here protects production until it is deployed.')}**\n${notes}${felt ? '\n' + felt : ''}\n## ${L('اللي اتغيّر', 'Changed')}\n\n| ID | ${L('المعيار | قبل | بعد | الدليل', 'Control | Before | After | Evidence')} |\n|---|---|---|---|---|\n${chg.map(v => `| ${v.id} | ${title(v.id)} | ${SN[old[v.id].s]} | ${shownStatus(v)} | ${cell(v.e)} |`).join('\n') || '| - | - | - | - | - |'}\n\n## ${L('اللي لسه مفتوح', 'Still open')}\n\n${findings(all) || '-'}\n${commits ? `\n## Commits\n\n${commits.split('\n').map(z => '- ' + z).join('\n')}\n` : ''}\n## ${L('حسب الفئة', 'By category')}\n\n${catTable(b, all)}\n`);
  dash(b, all); st.phase = 'after'; st.base = base; st.commit = g('rev-parse', 'HEAD') || st.commit; fs.writeFileSync(p('state.json'), JSON.stringify({ ...st, done: true }, null, 1));
  console.log(`${sum}\n\n${second}${refused.length ? L('⚠ اتقال إنها اتصلحت لكن الماسح لسه شايفها', '⚠ Claimed fixed but the scanner still finds them') + ': ' + refused.join(', ') + '\n\n' : ''}${unproved.length ? L('⚠ اتصلحت من غير اختبار ومن غير ما الكود يتقري تاني بعد التعديل', '⚠ Fixed, but neither tested nor read again after the edit') + ': ' + unproved.join(', ') + '\n\n' : ''}${felt ? felt + '\n' : ''}**${L('لسه مفتوح', 'Still open')} (${left.length}):**\n${left.slice(0, 12).map(v => `- ${v.id} (${v.sev}, ${v.type}): ${v.imp || title(v.id) + ' — ' + SN[v.s]}`).join('\n') || '-'}${left.length > 12 ? `\n- +${left.length - 12}: ${left.slice(12).map(v => v.id).join(', ')}` : ''}\n\n**${L('على الفريق النهارده', 'For the team today')}:**\n${man.filter(r => r[0] === 'today').slice(0, 6).map(r => `- ${r[1]} (${r[3]})`).join('\n') || '-'}\n\n${files('2-after')}`);
  process.exit(0);
}
console.error('usage: node report.js status|before|after <project> [--lang ar|en] [--allow-missing]'); process.exit(64);
