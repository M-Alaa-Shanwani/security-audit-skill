#!/usr/bin/env node
// security-guardrails checker: flags security problems in CHANGED lines only. Never prints secret values.
//   node check-changes.js --hook          Claude Code PostToolUse hook (hook JSON on stdin); exit 2 when something is found
//   node check-changes.js --staged        git pre-commit; exit 1 only for BLOCK findings
//   node check-changes.js --diff <base>   CI, e.g. origin/main; exit 1 only for BLOCK findings
//   node check-changes.js --file <path>   one file
//   node check-changes.js --self-test
// SECURITY_GUARD=warn never fails. One line: // security-ignore: RULE-ID reason. By path: .security/guardrails-allow.txt ("RULE-ID path-regex", * = any rule).
'use strict';
const fs = require('fs'), path = require('path'), os = require('os'), { spawnSync } = require('child_process');
// [id, severity, file regex, line regex, message]
const RULES = [
  ['SECRET-DB', 'BLOCK', "\\.(json|config|cs|ya?ml|env|xml)$", "(Password|Pwd)=[^;\"{*$<]{3,}", "Credential in a connection string. Read it from configuration / environment variables (ConnectionStrings__Default), never commit it. [CF-01]"],
  ['SECRET-KEY', 'BLOCK', ".", "BEGIN [A-Z ]*PRIVATE KEY|\"type\":\\s*\"service_account\"|(^|[^A-Za-z0-9-])sk-(proj-|ant-)?[A-Za-z0-9_-]{30,}|AIza[0-9A-Za-z_-]{35}|(validation|decryption)Key\\s*=\\s*[\"'][0-9A-Fa-f]{32,}|(AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{50,}|glpat-[0-9A-Za-z_-]{20,}|(sk|rk)_live_[0-9A-Za-z]{20,}|xox[abprs]-[0-9A-Za-z-]{20,}|hooks[.]slack[.]com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{20,}|SG[.][0-9A-Za-z_-]{16,}[.][0-9A-Za-z_-]{32,}|npm_[0-9A-Za-z]{36}|(AccountKey|SharedAccessKey)=[0-9A-Za-z+/]{40,}=*", "Private key, service-account file or API key in the change. Move it to a secret store / environment variable. [CF-01]"],
  ['SECRET-NAMED', 'BLOCK', "\\.(json|cs|ts|js|config|ya?ml|env)$", "\"?(secret|secretkey|apikey|api_key|signingkey|privatekey|clientsecret|passphrase|encryptionkey|accesstoken)[A-Za-z_]*\"?\\s*[:=]\\s*\\$?@?\"[^\"{}$<\\s]{8,}\"", "Hard-coded secret value. Use configuration bound from environment / user-secrets. [CF-01]"],
  ['FRONTEND-PAID-API', 'BLOCK', "\\.(ts|tsx|js|jsx|vue|html)$", "api\\.openai\\.com|api\\.anthropic\\.com|Bearer sk-|firebase-admin", "Paid/admin API called from frontend code: the key ships to every visitor. Call it through the backend with auth + rate limit. [XS-04]"],
  ['SQL-CONCAT', 'BLOCK', "\\.cs$", "(FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw|CommandText\\s*=|new SqlCommand)\\s*\\(?[^;]*(\\$\"|\"\\s*\\+)", "SQL built with interpolation/concatenation. Use FromSqlInterpolated / FromSql($\"...\") or SqlParameter. [IN-01]"],
  ['UNSAFE-DESERIALIZE', 'BLOCK', "\\.cs$", "BinaryFormatter|TypeNameHandling\\.(All|Auto|Objects)|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter", "Unsafe deserialization. Use System.Text.Json without polymorphic type names. [IN-06]"],
  ['ALLOW-ANONYMOUS', 'WARN', "\\.cs$", "\\[AllowAnonymous\\]|AllowAnonymous\\(\\)", "New anonymous endpoint. Confirm it must be public; add rate limiting and never let it write data or return other users data. [AC-01]"],
  ['UPLOAD-CLIENT-EXT', 'WARN', "\\.cs$", "GetExtension\\([A-Za-z_.]*FileName\\)", "Saved file extension taken from the client file name (allows .aspx/.html). Validate against an allowlist and derive the extension from the content. [FU-01]"],
  ['PATH-FROM-INPUT', 'WARN', "\\.cs$", "Path\\.Combine\\([^)]*(input|Input|request|Request|fileName|FileName|oldFileName|name)\\b", "Path built from request data. Use Path.GetFileName() and check Path.GetFullPath(...) stays inside the base folder. [IN-12]"],
  ['COMMAND-EXEC', 'WARN', "\\.cs$", "Process\\.Start\\(|ProcessStartInfo|cmd\\.exe|powershell(\\.exe)?[\\s\"]", "Process execution. Never pass request data; use ArgumentList and strict validation. [IN-03]"],
  ['HTML-SINK', 'WARN', "\\.(ts|html)$", "bypassSecurityTrust|\\[innerHTML\\]|\\.innerHTML\\s*=|insertAdjacentHTML|document\\.write|dangerouslySetInnerHTML|v-html", "Unsafe HTML sink. Render as text, or sanitize on the server (HtmlSanitizer/DOMPurify) before binding. [XS-01]"],
  ['SERVER-RAW-HTML', 'WARN', "\\.(cshtml|razor|cs)$", "Html\\.Raw\\(|MarkupString", "Raw HTML output. Encode user data. [XS-02]"],
  ['TOKEN-LOCALSTORAGE', 'WARN', "\\.(ts|js)$", "(localStorage|sessionStorage)\\.setItem\\([^)]*([Tt]oken|jwt|JWT)", "Token stored in web storage (stolen by any XSS). Prefer HttpOnly cookies or in-memory tokens. [AU-06]"],
  ['WEAK-RANDOM', 'WARN', "\\.(cs|ts|js)$", "new Random\\(|Math\\.random\\(", "Non-cryptographic random. For codes, OTPs, tokens and passwords use RandomNumberGenerator / crypto.getRandomValues. [CR-03]"],
  ['WEAK-CRYPTO', 'WARN', "\\.cs$", "MD5\\.Create|SHA1\\.Create|TripleDES|DES\\.Create|CipherMode\\.ECB", "Weak algorithm. Use SHA-256+/AES-GCM; passwords only via the Identity hasher. [CR-03]"],
  ['TLS-BYPASS', 'BLOCK', "\\.(cs|ts|js)$", "ServerCertificateCustomValidationCallback|DangerousAcceptAnyServerCertificateValidator|rejectUnauthorized:\\s*false", "TLS certificate validation disabled. [CR-04]"],
  ['CORS-OPEN', 'WARN', "\\.cs$", "AllowAnyOrigin\\(\\)|SetIsOriginAllowed\\([^)]*true", "Open CORS. Use an explicit origin list per environment. [AC-06]"],
  ['DIAGNOSTICS-ON', 'WARN', "\\.cs$", "ShowPII\\s*=\\s*true|LogCompleteSecurityArtifact\\s*=\\s*true|UseDeveloperExceptionPage\\(|EnableDetailedErrors\\s*=\\s*true|SendExceptionsDetailsToClients\\s*=\\s*true", "Diagnostic detail that must be Development-only (tokens/stack traces leak). Wrap in IsDevelopment(). [CF-03/LG-02]"],
  ['JWT-VALIDATION-OFF', 'BLOCK', "\\.cs$", "Validate(Issuer|Audience|Lifetime|IssuerSigningKey)\\s*=\\s*false|RequireHttpsMetadata\\s*=\\s*false", "Token validation disabled. [AU-05]"],
  ['CLIENT-PRICE', 'WARN', "\\.cs$", "input\\.(Total|TotalPrice|Price|UnitPrice|Vat|VAT|Discount|Amount|ShippingCost|IsPaid|PaymentStatus|OrderStatus)\\b", "Money/state value taken from the request. Recompute prices, VAT, discounts and status on the server. [BL-02/BL-03]"],
  ['WORKFLOW-INJECTION', 'WARN', "\\.ya?ml$", "(run|script):.*\\$\\{\\{[^}]*(github\\.head_ref|github\\.event\\.(pull_request\\.(title|body|head\\.(ref|label))|(issue|discussion)\\.(title|body)|(comment|review)\\.body|head_commit\\.message))", "Text that an outsider writes is put into a workflow command. Pass it through env: and use \"$NAME\" in the script. [SC-04]"],
  ['EMPTY-CATCH', 'WARN', "\\.(cs|ts)$", "catch\\s*(\\([^)]*\\))?\\s*\\{\\s*\\}", "Empty catch. Security checks must fail closed; log and rethrow. [LG-05]"],
  ['DEFAULT-ADMIN', 'WARN', ".", "1q2w3E\\*|\"123qwe\"|_C421AAEE0D114E9C|admin@abp\\.io|Admin@123|P@ssw0rd", "Framework default / weak credential. Generate a random password or set it from configuration. [AU-12]"],
].map(([id, sev, f, l, msg]) => ({ id, sev, f: new RegExp(f), l: new RegExp(l), msg }));
const SECRET_FILE = /\.(pfx|p12|pem|key|bak)$|(^|\/)\.env(\.(?!example|sample)|$)|firebase[\w-]*adminsdk.*\.json$|service[-_]?account.*\.json$|appsettings\.secrets\.json$/i;
const PROTECTION = /\[(Abp(Mvc|Api)?)?Authorize|\[\w+Only\b|DisableAuditing|RequestSizeLimit|EnableRateLimiting|UseRateLimiter|UseAuthorization|UseAuthentication|VerifySignature|FixedTimeEquals|AccessFailedAsync|ValidateAntiForgery|RemoteService\(false\)|CheckPolicyAsync|GetFileName\(|UseHsts|RequireAuthenticatedUser/;
const SKIP = /(^|\/)(node_modules|bin|obj|dist|\.angular|\.git|libs|security-reports|\.security)\/|\.min\.(js|css)$|(package-lock\.json|yarn\.lock)$|\.(md|txt|svg|png|jpg|webp|lock)$/;

function check(root, mode, arg) {
  // another diff program (diff.external) would replace the lines this check reads
  const git = (c, ...a) => spawnSync('git', ['-C', root, '-c', 'core.quotepath=off', '-c', 'core.fsmonitor=false', c, ...(c === 'diff' ? ['--no-ext-diff', '--no-textconv'] : []), ...a], { encoding: 'utf8', maxBuffer: 1 << 28 });
  const added = [], removed = [], newFiles = [], full = f => fs.existsSync(path.join(root, f)) ? fs.readFileSync(path.join(root, f), 'utf8').split(/\r?\n/) : [];
  const parse = d => { let f = '', n = 0; for (const l of d.split('\n')) { if (l.startsWith('+++ ')) f = l.slice(4).trim().replace(/^b\//, ''); else if (l.startsWith('@@')) n = +l.match(/\+(\d+)/)[1]; else if (l.startsWith('+')) added.push([f, n++, l.slice(1).replace(/\r$/, '')]); else if (l.startsWith('-') && !l.startsWith('---')) removed.push([f, n, l.slice(1).trim()]); } };
  if (mode === '--staged') { parse(git('diff', '--cached', '-U0', '--no-color', '--diff-filter=AMR').stdout || ''); newFiles.push(...(git('diff', '--cached', '--name-only', '--diff-filter=A').stdout || '').split('\n')); }
  else if (mode === '--diff') { parse(git('diff', '-U0', '--no-color', '--diff-filter=AMR', arg + '...HEAD').stdout || ''); newFiles.push(...(git('diff', '--name-only', '--diff-filter=A', arg + '...HEAD').stdout || '').split('\n')); }
  // one folder can have two spellings (short Windows names, links); git answers with the real one
  else { const real = f => { try { return fs.realpathSync.native(f); } catch { return f; } }, f = path.relative(real(root), real(path.resolve(root, arg))).replace(/\\/g, '/'); if (f.startsWith('..') || path.isAbsolute(f) || !fs.existsSync(path.join(root, f))) return []; if (git('ls-files', '--error-unmatch', '--', f).status === 0) parse(git('diff', '-U0', '--no-color', 'HEAD', '--', f).stdout || ''); else full(f).forEach((l, i) => added.push([f, i + 1, l])); }
  const allowFile = path.join(root, '.security', 'guardrails-allow.txt'), allow = fs.existsSync(allowFile) ? fs.readFileSync(allowFile, 'utf8').split(/\r?\n/).filter(l => l.trim() && !l.startsWith('#')).map(l => l.trim().split(/\s+/)) : [];
  const ok = (id, f) => allow.some(([r, re]) => (r === '*' || r === id) && re && new RegExp(re).test(f)), out = [];
  for (const f of newFiles) if (SECRET_FILE.test(f) && !ok('SECRET-FILE', f)) out.push({ sev: 'BLOCK', at: f, id: 'SECRET-FILE', msg: 'Key, certificate, backup or env file added to the repository. Keep it out of git and public folders. [CF-01/CF-09]' });
  for (const [f, n, l] of added) {
    if (SKIP.test(f) || l.length > 4000) continue; const ign = (l.match(/security-ignore:\s*([A-Z-]+|\*)/) || [])[1];
    if (/^\s*(\/\/|\*)/.test(l) && !/(Password|Pwd)=|sk-|AIza|PRIVATE KEY/.test(l) && !RULES.find(r => r.id === 'SECRET-KEY').l.test(l)) continue;
    for (const r of RULES) if (r.f.test(f) && r.l.test(l) && ign !== r.id && ign !== '*' && !ok(r.id, f)) out.push({ sev: r.sev, at: f + ':' + n, id: r.id, msg: r.msg });
    if (/\.cs$/.test(f) && /\bpublic\b.*\bclass \w+(AppService|Controller)\b/.test(l) && !/abstract/.test(l) && !ok('CLASS-NO-AUTH', f) && !/(\[|\.)(Abp(Mvc|Api)?)?Authorize[\](]|AllowAnonymous|RemoteService\((false|IsEnabled *= *false)\)|IntegrationService/.test(full(f).slice(Math.max(0, n - 9), n).join('\n'))) out.push({ sev: 'WARN', at: f + ':' + n, id: 'CLASS-NO-AUTH', msg: 'New service/controller without [Authorize(Permission)]: ABP/ASP.NET exposes it to anonymous users. Add a permission, or [RemoteService(false)] if it is internal. [AC-01]' });
  }
  // a deleted protection is a finding with no new code attached to it
  for (const [f, n, l] of removed) { const m = l.match(PROTECTION); if (!m || SKIP.test(f) || /^(\/\/|\*)/.test(l) || ok('CONTROL-REMOVED', f)) continue; const count = a => a.filter(x => x[0] === f && x[2].includes(m[0])).length; if (count(removed) > count(added)) out.push({ sev: 'WARN', at: f + ':' + n, id: 'CONTROL-REMOVED', msg: `A protection was removed near this line (${m[0]}). Confirm something else enforces it. [AC-01]` }); }
  const seen = new Set(); return out.filter(o => { const k = o.at + o.id; if (seen.has(k)) return false; seen.add(k); return true; });
}
function print(out) {
  if (!out.length) return; const b = out.filter(o => o.sev === 'BLOCK').length;
  console.error(`security-guardrails: ${b} blocking, ${out.length - b} warning(s) in the changed lines`);
  for (const o of out.sort((a, z) => a.sev.localeCompare(z.sev)).slice(0, 25)) console.error(`  ${o.sev.padEnd(5)} ${o.at}  [${o.id}] ${o.msg}`);
  if (out.length > 25) console.error(`  … ${out.length - 25} more`);
  console.error('  Fix them, or if intentional add  // security-ignore: <RULE-ID> <reason>  on that line.');
}
const [mode, arg] = process.argv.slice(2), warnOnly = process.env.SECURITY_GUARD === 'warn';
const rootOf = d => { const r = spawnSync('git', ['-C', d, 'rev-parse', '--show-toplevel'], { encoding: 'utf8' }); return r.status === 0 ? path.resolve(r.stdout.trim()) : path.resolve(d); };
if (mode === '--self-test') {
  const t = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-')), w = (f, s) => fs.writeFileSync(path.join(t, f), s);
  w('DemoAppService.cs', ['public class DemoAppService : ApplicationService {', ' var q = db.Orders.FromSqlRaw($"SELECT * FROM O WHERE N = {name}");', ' var n = Guid.NewGuid() + Path.GetExtension(file.FileName);', ' [AllowAnonymous]', ' order.Total = input.Total;', ' var code = new Random().Next(1000, 9999);', ' try { X(); } catch { }', ' var ok = new Random(); // security-ignore: WEAK-RANDOM shuffle only', '}'].join('\n'));
  w('appsettings.json', '{ "ConnectionStrings": { "Default": "Server=1.2.3.4;User Id=sa;Password=NotARealPass1;" } }'); w('a.ts', "h = { Authorization: 'Bearer sk-proj-" + '0'.repeat(37) + "' };\nel.innerHTML = x;");
  const g = (...a) => spawnSync('git', ['-C', t, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...a]); g('init', '-q'); w('Old.cs', '[Authorize(P.X)]\npublic class Old { }\n'); g('add', 'Old.cs'); g('commit', '-qm', 'x'); w('Old.cs', 'public class Old { }\n');
  const o = ['DemoAppService.cs', 'appsettings.json', 'a.ts', 'Old.cs'].flatMap(f => check(t, '--file', f)); let bad = 0;
  for (const r of ['CLASS-NO-AUTH', 'SQL-CONCAT', 'UPLOAD-CLIENT-EXT', 'ALLOW-ANONYMOUS', 'CLIENT-PRICE', 'WEAK-RANDOM', 'EMPTY-CATCH', 'SECRET-DB', 'FRONTEND-PAID-API', 'HTML-SINK', 'CONTROL-REMOVED']) { const h = o.some(x => x.id === r); if (!h) bad = 1; console.log((h ? 'ok   ' : 'FAIL ') + r); }
  const s = o.filter(x => x.id === 'WEAK-RANDOM').length === 1; if (!s) bad = 1; console.log((s ? 'ok   ' : 'FAIL ') + 'security-ignore respected'); const v = !JSON.stringify(o).includes('NotARealPass1'); if (!v) bad = 1; console.log((v ? 'ok   ' : 'FAIL ') + 'secret values not printed');
  fs.rmSync(t, { recursive: true, force: true }); process.exit(bad);
}
if (mode === '--hook') { let f = ''; try { f = JSON.parse(fs.readFileSync(0, 'utf8')).tool_input.file_path || ''; } catch { } if (!f || !fs.existsSync(f)) process.exit(0); const o = check(rootOf(path.dirname(path.resolve(f))), '--file', path.resolve(f)); print(o); process.exit(o.length && !warnOnly ? 2 : 0); }
if (['--staged', '--diff', '--file'].includes(mode) && (mode === '--staged' || arg)) { const o = check(rootOf(process.cwd()), mode, mode === '--file' ? path.resolve(arg) : arg); print(o); process.exit(!warnOnly && o.some(x => x.sev === 'BLOCK') ? 1 : 0); }
console.error('usage: node check-changes.js --hook | --staged | --diff <base> | --file <path> | --self-test'); process.exit(64);
