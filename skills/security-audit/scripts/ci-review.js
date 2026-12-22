#!/usr/bin/env node
// Used by templates/github-review.yml. Stands alone: it is copied to .security/ in the project.
//   node ci-review.js needed <base>   does this pull request touch anything worth an AI review? prints needed=true|false
//   node ci-review.js report          reads the review (JSON in REVIEW), writes the summary; exit 1 for Critical/High or no answer
// Label "security-review" always asks for the review (labels as a JSON list in LABELS).
'use strict';
const fs = require('fs'), { spawnSync } = require('child_process');
const FILE = /(auth|login|signin|account|password|otp|token|session|permission|role|user|customer|payment|gateway|webhook|callback|checkout|cart|order|coupon|wallet|refund|payout|price|upload|file|encrypt|crypt|sign|middleware|startup|program|module|policy|proxy)[^/]*\.(cs|ts|tsx|js|jsx|vue|py|php|java|go|rb|cshtml|liquid)$|(AppService|Controller|Hub|Filter|routes?)\w*\.(cs|ts|js|py|php|java)$|(^|\/)(appsettings[^/]*\.json|web\.config|nginx[^/]*|Dockerfile[^/]*|docker-compose[^/]*|\.env[^/]*)$|(^|\/)\.(github|security)\//i;
const LINE = /Authorize|AllowAnonymous|permission|RateLimit|Antiforgery|CORS|SqlRaw|innerHTML|bypassSecurity|Html\.Raw|Process\.Start|child_process|eval\(|IgnoreQueryFilters|RemoteService|password|secret|jwt|cookie/i;
const NOISE = /(^|\/)(node_modules|bin|obj|dist|docs?)\/|\.(md|txt|svg|png|jpe?g|webp|lock)$|package-lock\.json$|(^|\/)(tests?|__tests__)\/|\.(spec|test)\./i;
const mask = s => String(s ?? '').replace(/((?:password|pwd|secret|token|api[_-]?key)\w*["']?\s*[:=]\s*["']?)[^\s"';,]{3,}/gi, '$1***').replace(/(sk-(?:proj-|ant-)?|AKIA|AIza|gh[pousr]_|eyJ)[\w.\-]{8,}/g, '$1***').replace(/[\r\n]+/g, ' ');
const cell = s => mask(s).replace(/[|<>]/g, c => ({ '|': '\\|', '<': '&lt;', '>': '&gt;' }[c])).slice(0, 600);
const [cmd, base] = process.argv.slice(2);

if (cmd === 'needed') {
  const git = (...a) => spawnSync('git', ['-c', 'core.quotepath=off', ...a], { encoding: 'utf8', maxBuffer: 1 << 28 }), d = git('diff', '-U0', '--no-color', '--no-ext-diff', `${base}...HEAD`), n = git('diff', '--name-only', `${base}...HEAD`);
  let why = ''; if (!base || d.status || n.status) why = 'the diff could not be read'; else if (/"security-review"/.test(process.env.LABELS || '')) why = 'label security-review';
  else { const names = n.stdout.split('\n').filter(f => f && !NOISE.test(f)), hit = names.find(f => FILE.test(f)); if (hit) why = hit; else { let f = ''; for (const l of d.stdout.split('\n')) { if (/^(---|\+\+\+) /.test(l)) { if (!/\/dev\/null/.test(l)) f = l.slice(6); } else if (/^[+-]/.test(l) && !NOISE.test(f) && LINE.test(l)) { why = `a security-related line in ${f}`; break; } } } }
  console.log(`needed=${!!why}`); console.log(why ? 'Reason: ' + mask(why) : 'Nothing security-related changed: no AI review, no cost.');
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `needed=${!!why}\n`); process.exit(0);
}
if (cmd === 'report') {
  let r = null; try { r = JSON.parse(process.env.REVIEW || ''); } catch { /* no answer */ }
  const out = s => { console.log(s); if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, s + '\n'); };
  if (!r || !Array.isArray(r.findings)) { out('**The security review did not finish.** This pull request was not reviewed. Run the job again, or review it by hand.'); process.exit(1); }
  const S = ['Critical', 'High', 'Medium', 'Low'], rank = x => { const i = S.indexOf(x.severity); return i < 0 ? 1 : i; }, f = r.findings.slice().sort((a, b) => rank(a) - rank(b)), bad = f.filter(x => rank(x) < 2); // an unknown severity counts as High
  out(`## Security review\n\n${f.length ? `| Severity | Where | Problem | Who can do it | Fix |\n|---|---|---|---|---|\n${f.map(x => `| ${cell(x.severity)} | ${cell(x.file)}:${parseInt(x.line, 10) || '?'} | ${cell(x.problem)} | ${cell(x.attacker)} | ${cell(x.fix)} |`).join('\n')}` : 'No problem found in this change.'}\n\nChecked: ${cell(r.checked)}\n\nWritten by an AI from reading the code. It can miss things and can be wrong.`);
  process.exit(bad.length ? 1 : 0);
}
console.error('usage: node ci-review.js needed <base> | report'); process.exit(64);
