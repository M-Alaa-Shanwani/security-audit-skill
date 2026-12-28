#!/usr/bin/env node
// Shares the work with helper agents: small, masked files go out, short tables come back, and nothing counts until it is checked here.
//   node team.js split  <project>   cuts the unread code into packs, one reader file per helper (only when it pays off)
//   node team.js merge  <project>   takes the complete answers into methods-review.tsv; incomplete packs stay unread
//   node team.js claims <project>   serious findings for a checker who does not see how they were found
//   node team.js patch  <project>   the fixes of this branch for a reviewer who did not write them
// Files in security-reports/data/team:
//   result-N.tsv     Key  ok|public|fix|ask  Severity  Why(file:line)  Control      extra finding: the key is +
//   checks-N.tsv     ID   stands|refuted|unsure  Severity  Why(file:line)
//   patch-check.tsv  ID   closed|open|breaks|newhole  Why(file:line)
'use strict';
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const CONTROLS = require('./controls.js'), METHODS = require('./methods.js'), { mask } = require('./mask.js');
const byId = Object.fromEntries(CONTROLS.map(c => [c.id, c])), SEV = ['Critical', 'High', 'Medium', 'Low'], SERIOUS = ['access', 'auth', 'money', 'upload', 'input'];
const tsv = f => fs.existsSync(f) ? fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim() && !l.startsWith('#')).map(l => l.split('\t').map(x => x.trim())) : [];
const json = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const textOf = f => fs.existsSync(f) ? fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '') : '';
const REF = /((?:[\w.@-]+\/)*[\w.@-]+\.[A-Za-z]\w*):(\d+)/g;

// a check belongs to one claim about one state of the code: change either and it no longer counts
const trees = {};
function claimHash(root, id, evidence, route) {
  const tree = trees[root] ??= METHODS.projectFiles(root), names = [...`${evidence} ${route || ''}`.matchAll(REF)].map(m => m[1]);
  return METHODS.hash([id, evidence, route || '', ...names.flatMap(n => tree.filter(f => ('/' + f).endsWith('/' + n)).map(f => textOf(path.join(root, f))))].join('\n'));
}
function votes(root, D, id, evidence, route) {
  const T = path.join(D, 'team'), h = claimHash(root, id, evidence, route), v = { stands: 0, refuted: 0, unsure: 0, sev: '', why: '' };
  for (const c of json(path.join(T, 'claims.json'), [])) if (c.items[id] === h) for (const r of tsv(path.join(T, `checks-${c.n}.tsv`)).filter(x => x[0] === id).slice(-1)) {
    const d = (r[1] || '').toLowerCase(); if (!(d in v) || !/\.\w+:\d+/.test(r[3] || '')) { v.unsure++; continue; } // no line named, no vote
    v[d]++; if (d === 'refuted') v.why = r[3]; if (d === 'stands' && SEV.indexOf(r[2]) > SEV.indexOf(v.sev)) v.sev = r[2];
  }
  return v;
}
// what the independent reviewer said about each fix, only if nothing was committed since
function fixChecks(root, D) {
  const T = path.join(D, 'team'), head = spawnSync('git', [...require('./git.js').SAFE, '-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim(), p = json(path.join(T, 'patch.json'), {});
  return p.head && p.head === head ? Object.fromEntries(tsv(path.join(T, 'patch-check.tsv')).map(r => [r[0], { d: (r[1] || '').toLowerCase(), why: r[2] || '' }])) : {};
}
module.exports = { votes, fixChecks };
if (require.main !== module) return;

const argv = process.argv.slice(2), outArg = argv.find(a => a.startsWith('--out=')), [cmd, proj] = argv.filter(a => !a.startsWith('--'));
const ROOT = path.resolve(proj || '.'), D = outArg ? path.resolve(outArg.slice(6)) : path.join(ROOT, 'security-reports', 'data'), T = path.join(D, 'team'), t = f => path.join(T, f);
const stop = (m, c) => { console.error(m); process.exit(c); };
if (!['split', 'merge', 'claims', 'patch'].includes(cmd)) stop('usage: node team.js split|merge|claims|patch <project>', 64);
if (!fs.existsSync(path.join(D, 'state.json'))) stop('No scan yet. Run: node scan.js <project>', 1);
fs.mkdirSync(T, { recursive: true });
const tree = METHODS.projectFiles(ROOT), lineCount = {};
const badRef = why => { const refs = [...(why || '').matchAll(REF)]; if (!refs.length) return 'needs file:line'; const wrong = refs.find(([, f, n]) => !tree.some(z => ('/' + z).endsWith('/' + f) && +n >= 1 && +n <= (lineCount[z] ??= textOf(path.join(ROOT, z)).split(/\r?\n/).length))); return wrong ? `no such line in the project: ${wrong[0]}` : ''; };

function merge() {
  const packs = json(t('packs.json'), []), REV = path.join(D, 'methods-review.tsv'), said = [], extra = [], ask = []; let open = 0;
  for (const p of packs.filter(x => !x.merged)) {
    const rows = tsv(t(`result-${p.n}.tsv`)), need = [...p.keys, ...p.files.map(f => 'FILE:' + f)], got = {}, bad = [];
    if (!rows.length) { said.push(`pack ${p.n}: no answer (${need.length} items stay unread)`); open++; continue; }
    if (p.reads.some(r => METHODS.hash(textOf(path.join(ROOT, r.f))) !== r.h)) { said.push(`pack ${p.n}: the code changed since the split; run split again`); open++; continue; }
    for (const r of rows) {
      const [key, d0, sev, why, ctl] = r, d = (d0 || '').toLowerCase(), where = badRef(why);
      if (key !== '+' && !need.includes(key)) { bad.push(`${key} is not in this pack`); continue; }
      if (!['ok', 'public', 'fix', 'ask'].includes(d)) { bad.push(`${key}: decision must be ok, public, fix or ask`); continue; }
      if (where && d !== 'ask') { bad.push(`${key}: ${where}`); continue; }
      if (d === 'fix' && (!SEV.includes(sev) || !byId[ctl])) { bad.push(`${key}: fix needs a severity and a control ID`); continue; }
      const row = [key, d, sev || '', mask(why || ''), ctl || '']; if (key === '+') extra.push(row); else got[key] = row;
    }
    const left = need.filter(k => !got[k]); if (left.length && !bad.length) bad.push(`no line for ${left.slice(0, 5).join(', ')}${left.length > 5 ? ` +${left.length - 5}` : ''}`);
    if (bad.length) { said.push(`pack ${p.n}: not taken: ${bad.slice(0, 5).join('; ')}${bad.length > 5 ? `; +${bad.length - 5}` : ''}`); open++; continue; }
    const keep = tsv(REV).filter(r => !got[r[0]]); fs.writeFileSync(REV, [...keep, ...p.keys.map(k => got[k])].map(r => r.join('\t')).join('\n') + '\n');
    const shown = path.join(D, 'shown.json'); fs.writeFileSync(shown, JSON.stringify([...new Set([...json(shown, []), ...p.keys])]));
    const log = METHODS.readLog(D); for (const r of p.reads) for (const [a, b] of r.r) log.add(r.f, textOf(path.join(ROOT, r.f)), a, b); log.save();
    for (const r of Object.values(got)) { if (r[1] === 'fix') extra.push(r); if (r[1] === 'ask') ask.push(r); }
    p.merged = true; said.push(`pack ${p.n}: ${p.keys.length} methods merged${p.files.length ? `, ${p.files.length} files read` : ''}`);
  }
  fs.writeFileSync(t('packs.json'), JSON.stringify(packs)); return { said, extra, ask, open };
}

if (cmd === 'merge') {
  const r = merge(); console.log(r.said.join('\n') || 'Nothing to merge');
  if (r.extra.length) console.log(`\nReported holes (${r.extra.length}). Read the cited lines yourself, then put each cause in verdicts.tsv:\n` + r.extra.sort((a, b) => SEV.indexOf(a[2]) - SEV.indexOf(b[2])).map(x => `${x[2]}\t${x[4]}\t${x[0]}\t${x[3]}`).join('\n'));
  if (r.ask.length) console.log(`\nQuestions for the owner:\n` + r.ask.map(x => `${x[0]}\t${x[3]}`).join('\n'));
  if (r.open) { console.log(`\n${r.open} packs are still open: send their reader file once more, or read the rest with "scan.js next".`); process.exit(2); }
}
if (cmd === 'split') {
  const old = merge(); if (old.extra.length) console.log('Holes reported by an earlier split:\n' + old.extra.map(x => x.join('\t')).join('\n') + '\n');
  for (const f of fs.readdirSync(T)) if (/^(pack|reader|result)-\d+\.(md|tsv)$|^packs\.json$/.test(f)) fs.unlinkSync(t(f));
  // the packs are cut in a copy of the state, so nothing counts as read before a helper has answered
  const W = t('work'); fs.rmSync(W, { recursive: true, force: true }); fs.mkdirSync(W); for (const f of ['reads.json', 'shown.json', 'methods-review.tsv']) if (fs.existsSync(path.join(D, f))) fs.copyFileSync(path.join(D, f), path.join(W, f));
  const packs = [], bodies = [], has = (r, f, n) => r[f] && r[f].r.some(([a, b]) => n >= a && n <= b);
  for (let i = 0; i < 80; i++) {
    const before = json(path.join(W, 'reads.json'), {}), r = spawnSync(process.execPath, [path.join(__dirname, 'scan.js'), 'next', ROOT, '--out=' + W], { encoding: 'utf8', maxBuffer: 1 << 28 }); if (r.status) stop(r.stderr || 'scan.js next failed', 1);
    const body = r.stdout.split(/\n\n## (?:Left|DONE)/)[0].replace(/^Write one line per method.*\n/, '').replace(/^\(\d+ methods were shown earlier.*\n+/, ''), keys = [...body.matchAll(/^### (.+?) · /gm)].map(m => m[1]), files = [...body.matchAll(/^## FILE (.+)$/gm)].map(m => m[1]);
    if (keys.length || files.length) {
      const after = json(path.join(W, 'reads.json'), {}), reads = [];
      for (const f in after) { const same = before[f] && before[f].h === after[f].h, o = []; for (const [a, b] of after[f].r) for (let n = a; n <= b; n++) if (!same || !has(before, f, n)) { const l = o[o.length - 1]; if (l && n === l[1] + 1) l[1] = n; else o.push([n, n]); } if (o.length) reads.push({ f, h: after[f].h, r: o }); }
      packs.push({ n: packs.length + 1, keys, files, reads }); bodies.push(body);
    }
    if (/\n## DONE/.test(r.stdout) || !(keys.length || files.length)) break;
  }
  for (const f of ['methods.tsv', 'leads.tsv']) if (fs.existsSync(path.join(W, f))) fs.copyFileSync(path.join(W, f), path.join(D, f));
  fs.rmSync(W, { recursive: true, force: true });
  if (packs.length <= 2) { console.log(`Only ${packs.length} pack(s) of code left: read it yourself with "scan.js next", helpers would cost more than they save.`); process.exit(0); }
  packs.forEach((p, i) => fs.writeFileSync(t(`pack-${p.n}.md`), bodies[i] + '\n')); fs.writeFileSync(t('packs.json'), JSON.stringify(packs));
  const helpers = Math.max(2, Math.min(6, Math.ceil(packs.length / 3))), jobs = Array.from({ length: helpers }, () => []); packs.forEach((p, i) => jobs[i % helpers].push(p));
  jobs.forEach((j, i) => fs.writeFileSync(t(`reader-${i + 1}.md`), `# Reader ${i + 1}\nProject root: ${ROOT}\nInstructions: ${path.join(__dirname, '..', 'references', 'team.md')} (section Reader)\n\nDo the packs one after the other and write each result before you open the next pack.\n${j.map(p => `\n## Pack ${p.n}\nRead: ${t(`pack-${p.n}.md`)}\nWrite: ${t(`result-${p.n}.tsv`)}\nOne line for each of these ${p.keys.length + p.files.length} keys:\n${[...p.keys, ...p.files.map(f => 'FILE:' + f)].join('\n')}\n`).join('')}`));
  console.log(`${packs.length} packs, ${packs.reduce((a, p) => a + p.keys.length, 0)} methods, ${helpers} readers. Start them together, one helper per file:\n${jobs.map((_, i) => '  ' + t(`reader-${i + 1}.md`)).join('\n')}\nWhen all are back: team.js merge P`);
}
if (cmd === 'claims') {
  const proof = Object.fromEntries(tsv(path.join(D, 'challenge.tsv')).map(r => [r[0], r])), mine = tsv(path.join(D, 'verdicts.tsv')), seen = new Set(mine.map(r => r[0]));
  const auto = tsv(path.join(D, 'draft.tsv')).filter(r => !seen.has(r[0])).map(r => [r[0], r[2], r[3], r[4], r[5], r[6], r[7]]);
  const list = [...mine, ...auto].filter(r => byId[r[0]] && SERIOUS.includes(byId[r[0]].topic) && /^(FAIL|PARTIAL)$/i.test(r[1]) && ['Critical', 'High'].includes(r[2]) && !/^MANUAL$/i.test(r[6] || '')).map(r => ({ id: r[0], e: r[3] || '', imp: r[4] || '', x: proof[r[0]] || [] })).filter(c => { const v = votes(ROOT, D, c.id, c.e, c.x[2]); return !(v.stands + v.unsure) && v.refuted < 2; });
  if (!list.length) { console.log('No serious finding is waiting for a check.'); process.exit(0); }
  const all = json(t('claims.json'), []), made = [];
  for (let i = 0; i < list.length; i += 8) {
    const n = all.reduce((a, c) => Math.max(a, c.n), 0) + 1, part = list.slice(i, i + 8); all.push({ n, items: Object.fromEntries(part.map(c => [c.id, claimHash(ROOT, c.id, c.e, c.x[2])])) }); made.push(n);
    fs.writeFileSync(t(`claims-${n}.md`), `# Checker\nProject root: ${ROOT}\nInstructions: ${path.join(__dirname, '..', 'references', 'team.md')} (section Checker)\nWrite: ${t(`checks-${n}.tsv`)}\n${part.map(c => `\n## ${c.id} ${byId[c.id].en}\nClaim: ${mask(c.e)}${c.imp ? `\nSaid to lead to: ${mask(c.imp)}` : ''}${c.x[1] ? `\nAttacker: ${mask(c.x[1])}` : ''}${c.x[2] ? `\nRoute: ${mask(c.x[2])}` : ''}\n`).join('')}`);
  }
  fs.writeFileSync(t('claims.json'), JSON.stringify(all)); console.log(`${list.length} findings to check. One fresh helper per file:\n${made.map(n => '  ' + t(`claims-${n}.md`)).join('\n')}\nThen run report.js before again.`);
}
if (cmd === 'patch') {
  const st = json(path.join(D, 'state.json'), {}), git = (...a) => spawnSync('git', [...require('./git.js').SAFE, '-C', ROOT, '-c', 'core.quotepath=off', ...a], { encoding: 'utf8', maxBuffer: 1 << 28 }), base = st.base || st.commit, d = git('diff', '--no-ext-diff', '--no-textconv', '--no-color', `${base}..HEAD`, '--', '.', ':!security-reports', ':!*package-lock.json', ':!*yarn.lock');
  if (!base || d.status) stop('The audited commit is not in this git history, so there is no diff to review', 1); if (!d.stdout.trim()) stop('No committed change since the audit', 1);
  const was = Object.fromEntries(tsv(path.join(D, 'before.tsv')).map(r => [r[0], r])), work = tsv(path.join(D, 'after-verdicts.tsv')).filter(r => was[r[0]] && /^(FAIL|PARTIAL)$/.test(was[r[0]][2]) && /^(PASS|PARTIAL)$/i.test(r[1])), told = tsv(path.join(D, 'effects.tsv')), proof = Object.fromEntries(tsv(path.join(D, 'challenge.tsv')).map(r => [r[0], r]));
  if (!work.length) stop('after-verdicts.tsv names no fixed finding yet', 1); fs.rmSync(t('patch-check.tsv'), { force: true });
  fs.writeFileSync(t('patch.json'), JSON.stringify({ head: git('rev-parse', 'HEAD').stdout.trim() }));
  fs.writeFileSync(t('patch.md'), `# Fix reviewer\nProject root: ${ROOT}\nInstructions: ${path.join(__dirname, '..', 'references', 'team.md')} (section Fix reviewer)\nWrite: ${t('patch-check.tsv')}\n\n## Findings these changes should close\n${work.map(r => `- ${r[0]} ${byId[r[0]] ? byId[r[0]].en : ''}: ${mask(was[r[0]][4])}${(proof[r[0]] || [])[2] ? ` | route: ${mask(proof[r[0]][2])}` : ''}${/PARTIAL/i.test(r[1]) ? ' | said to be closed only in part' : ''}`).join('\n')}\n\n## What the author says changes for people\n${told.map(r => '- ' + mask(r.join(' | '))).join('\n') || '- nothing recorded'}\n\n## Diff (secret values masked)\n${d.stdout.split('\n').map(mask).join('\n')}\n`);
  console.log(`${work.length} fixes to review. One fresh helper: ${t('patch.md')}\nThen run report.js after.`);
}
