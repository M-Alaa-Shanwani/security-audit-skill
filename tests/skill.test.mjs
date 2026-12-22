// Offline tests. The sample project is generated in a temporary folder; its secrets are made up here.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const skill = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'skills', 'security-audit');
const run = (cmd, ...args) => { const r = spawnSync(cmd, args, { encoding: 'utf8' }); return { code: r.status, out: r.stdout + r.stderr }; };
const node = (script, ...args) => run(process.execPath, path.join(skill, 'scripts', script), ...args);
const dbPassword = 'Made' + 'Up' + 'Value77', aiKey = 'sk-' + 'proj-' + 'a1'.repeat(20);
let root, scan, report;
const write = (file, text) => { const p = path.join(root, file); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, text); };

before(() => {
  root = mkdtempSync(path.join(tmpdir(), 'demo-shop-'));
  write('src/Demo.Web/appsettings.json', JSON.stringify({ ConnectionStrings: { Default: `Server=203.0.113.10;User Id=sa;Password=${dbPassword};` } }));
  write('src/Demo.Web/BookAppService.cs', `using Volo.Abp.Application.Services;
public class BookAppService : ApplicationService
{
    public async Task DeleteAsync(Guid id)
    {
        await _db.Database.ExecuteSqlRawAsync($"DELETE FROM Books WHERE Id = '{id}'");
    }
}
`);
  write('src/Demo.Web/DemoModule.cs', `public class DemoModule
{
    public void Configure()
    {
        services.AddRateLimiter(options => options.PermitLimit = 100);
    }
}
`);
  write('web/src/ai.ts', `export const headers = { Authorization: 'Bearer ${aiKey}' };\n`);
  scan = node('scan.js', root, '--no-deps');
  report = node('report.js', 'before', root, '--allow-missing', '--lang', 'en');
});
after(() => rmSync(root, { recursive: true, force: true }));

const verdict = id => readFileSync(path.join(root, 'security-reports/data/before.tsv'), 'utf8').split('\n').map(l => l.split('\t')).find(c => c[0] === id)[2];

test('finds planted problems', () => {
  assert.equal(scan.code, 0, scan.out);
  for (const id of ['CF-01', 'IN-01', 'XS-04']) assert.equal(verdict(id), 'FAIL', id);
  assert.match(scan.out, /BookAppService\.cs.*Delete/);
});

test('a rate limiter that is never activated fails', () => assert.equal(verdict('RL-01'), 'FAIL'));

test('an active rate limiter is left for judgement', () => {
  const file = path.join(root, 'src/Demo.Web/DemoModule.cs'), old = readFileSync(file, 'utf8');
  writeFileSync(file, old.replace('services.Add', 'app.UseRateLimiter();\n        services.Add'));
  const out = node('scan.js', root, '--no-deps', '--full', '--out=' + path.join(root, 'other')).out;
  writeFileSync(file, old);
  assert.doesNotMatch(out, /RL-01 FAIL/);
  assert.match(out, /RL-01 Rate limiting/);
});

test('missing Dependabot is a decision, not a finding to fix', () => {
  assert.equal(verdict('SC-05'), 'MANUAL');
  const plan = readFileSync(path.join(root, 'security-reports', readdirSync(path.join(root, 'security-reports')).find(f => f.endsWith('1-before.md'))), 'utf8').split('## Fix plan')[1].split('## All controls')[0];
  assert.doesNotMatch(plan, /SC-05/);
});

test('writes the reports and the dashboard', () => {
  assert.equal(report.code, 0, report.out);
  const files = readdirSync(path.join(root, 'security-reports')).join(' ');
  for (const name of ['1-before.md', '3-manual-actions.md', 'dashboard.html']) assert.ok(files.includes(name), name);
});

test('never prints or stores a secret value', () => {
  const seen = [scan.out, report.out, node('scan.js', 'read', root, 'appsettings.json:1-5').out];
  const collect = d => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); e.isDirectory() ? collect(p) : seen.push(readFileSync(p, 'utf8')); } };
  collect(path.join(root, 'security-reports'));
  for (const secret of [dbPassword, aiKey]) assert.ok(!seen.some(t => t.includes(secret)));
});

test('has 100 unique controls', () => {
  const ids = [...readFileSync(path.join(skill, 'scripts/controls.js'), 'utf8').matchAll(/^\['([A-Z]{2}-\d\d)'/gm)].map(m => m[1]);
  assert.equal(new Set(ids).size, 100);
  assert.equal(ids.length, 100);
});

test('guardrails pass their self-test', () => {
  const r = node('check-changes.js', '--self-test');
  assert.equal(r.code, 0, r.out);
});

test('log scan reports attack patterns and hides passwords', { skip: process.platform === 'win32' }, () => {
  write('logs/access.log', `2026-01-01 203.0.113.5 GET /files?name=../../web.config password=${dbPassword} curl/8 200\n`);
  const r = run('bash', path.join(skill, 'scripts/scan-logs.sh'), path.join(root, 'logs'));
  assert.match(r.out, /Path traversal/);
  assert.ok(!r.out.includes(dbPassword));
});

// ---- method review: a second made-up project
const shop = {}, inShop = (...f) => path.join(shop.root, ...f), data = f => inShop('security-reports/data', f);
const shopFile = (file, text) => { mkdirSync(path.dirname(inShop(file)), { recursive: true }); writeFileSync(inShop(file), text); };
const verdictRow = (...c) => c.join('\t') + '\n', before2 = () => node('report.js', 'before', shop.root, '--allow-missing', '--lang', 'en');
const rowOf = id => readFileSync(data('before.tsv'), 'utf8').split('\n').map(l => l.split('\t')).find(c => c[0] === id);

before(() => {
  shop.root = mkdtempSync(path.join(tmpdir(), 'demo-shelf-'));
  shopFile('src/Shelf.Web/ShelfAppService.cs', `using Volo.Abp.Application.Services;
public class ShelfAppService : ApplicationService
{
    [Authorize("Shelf.Create")]
    public async Task CreateAsync(ShelfDto input)
    {
        await _shelves.InsertAsync(new Shelf(input.Name));
    }
    [Authorize("Shelf.Update")]
    public async Task UpdateAsync(Guid id, ShelfDto input)
    {
        await _shelves.UpdateAsync(new Shelf(input.Name));
    }
    [Authorize("Shelf.Delete")]
    public async Task DeleteAsync(Guid id)
    {
        await _shelves.DeleteAsync(id);
    }
    public async Task ImportOldAsync(Guid id)
    {
        await _shelves.DeleteAsync(id);
    }
}
`);
  shopFile('src/Shelf.Web/TokenController.cs', `public class TokenController : AbpController
{
    [HttpPost("token")]
    public async Task<IActionResult> Exchange(string client)
    {
        if (client == "shelf_Console")
        {
            await CheckStaffAsync();
        }
        return Ok();
    }
    // [Authorize]
    [HttpPost("token/revoke")]
    public async Task<IActionResult> Revoke(Guid id)
    {
        await _tokens.DeleteAsync(id);
        return Ok();
    }
}
`);
  shopFile('src/Shelf.Web/ShelfWebModule.cs', `[DependsOn(typeof(AbpAccountHttpApiModule))]
public class ShelfWebModule : AbpModule
{
    public void Configure() { app.UseRouting(); }
}
`);
  shopFile('web/src/environment.ts', `export const environment = { clientId: 'Shelf_Console' };\n`);
  shop.scan = node('scan.js', shop.root, '--no-deps');
  shop.methods = node('scan.js', 'methods', shop.root);
});
after(() => rmSync(shop.root, { recursive: true, force: true }));

test('lists methods, forgotten protection, and package endpoints', () => {
  assert.equal(shop.methods.code, 0, shop.methods.out);
  assert.match(shop.methods.out, /SIBLING: .*ShelfAppService\.ImportOld/);
  assert.match(shop.methods.out, /COMMENTED-AUTH: .*TokenController\.Revoke/);
  assert.match(shop.methods.out, /AbpAccountHttpApiModule/);
});

test('flags a guard that compares with a spelling nobody sends', () => {
  assert.match(shop.methods.out, /TokenController\.cs:6 code expects "shelf_Console", .* has "Shelf_Console"/);
});

test('refuses a PASS on code that was never read, then accepts it after reading', () => {
  writeFileSync(data('verdicts.tsv'), verdictRow('AC-02', 'PASS', '', 'ShelfAppService.cs:4-8 permission on writes'));
  let r = before2();
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /PASS not accepted.*AC-02/);
  assert.equal(rowOf('AC-02')[2], 'MANUAL');
  node('scan.js', 'read', shop.root, 'ShelfAppService.cs:4-8');
  r = before2();
  assert.equal(rowOf('AC-02')[2], 'PASS', r.out);
  assert.equal(rowOf('AC-02')[10], 'lines');
  node('scan.js', 'read', shop.root, 'ShelfAppService.cs:1-40');
  before2();
  assert.equal(rowOf('AC-02')[10], 'read');
  const text = readFileSync(inShop('security-reports', readdirSync(inShop('security-reports')).find(f => f.endsWith('1-before.md'))), 'utf8');
  assert.match(text, /AC-02 .*Pass \(read in full\)/);
});

test('counts as tested only with an existing test file', () => {
  writeFileSync(data('verdicts.tsv'), verdictRow('AC-02', 'PASS', '', 'ShelfPermissionTests.cs:3 blocks a customer', '', '', '', '', 'proved'));
  before2();
  assert.equal(rowOf('AC-02')[2], 'MANUAL');
  shopFile('test/Shelf.Tests/ShelfPermissionTests.cs', 'public class ShelfPermissionTests\n{\n    [Fact] public void Blocks() { }\n}\n');
  before2();
  assert.equal(rowOf('AC-02')[10], 'tested');
  rmSync(inShop('test'), { recursive: true });
});

test('method decisions are validated and the rest is reported as not reviewed', () => {
  writeFileSync(data('verdicts.tsv'), '');
  let r = before2();
  assert.match(r.out, /Methods: 6 reachable · 0 read .* 3 not reviewed/, r.out);
  let pack = '', n = 0;
  do pack = node('scan.js', 'next', shop.root).out; while (!/## DONE/.test(pack) && ++n < 9);
  assert.match(pack, /DONE reading/);
  writeFileSync(data('methods-review.tsv'), verdictRow('ShelfAppService.ImportOld', 'fix', 'High', 'open delete'));
  r = before2();
  assert.equal(r.code, 2);
  assert.match(r.out, /needs file:line[\s\S]*needs a control ID/);
  writeFileSync(data('methods-review.tsv'), verdictRow('ShelfAppService.ImportOld', 'fix', 'High', 'open delete (ShelfAppService.cs:19)', 'AC-02') + verdictRow('TokenController.Exchange', 'public', '', 'login') + verdictRow('TokenController.Revoke', 'ask', '', 'does the app call it?') + verdictRow('Gone.Method', 'ok', '', 'old'));
  writeFileSync(data('verdicts.tsv'), verdictRow('AC-02', 'PASS', '', 'ShelfAppService.cs:4-8 permission on writes'));
  r = before2();
  assert.equal(r.code, 2);
  assert.match(r.out, /AC-02 is marked PASS, but methods-review reports a hole/);
  writeFileSync(data('verdicts.tsv'), verdictRow('AC-02', 'FAIL', 'High', 'ShelfAppService.cs:19 open delete', 'x', 'y', 'CODE', '3', 'traced'));
  r = before2();
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /3 read · 1 to fix · 1 to ask · 0 not reviewed/);
  assert.match(r.out, /no such method now: Gone\.Method/);
  assert.match(node('scan.js', 'next', shop.root).out, /DONE: every method has a decision/);
});

test('editing a file brings its methods back for review', () => {
  const f = inShop('src/Shelf.Web/ShelfAppService.cs');
  writeFileSync(f, readFileSync(f, 'utf8').replace('_shelves.DeleteAsync(id);\n    }\n}', '_shelves.HardDeleteAsync(id);\n    }\n}'));
  const out = node('scan.js', 'next', shop.root).out;
  assert.match(out, /### ShelfAppService\.ImportOld/);
  assert.doesNotMatch(out, /### TokenController/);
});

test('a fix that depends on an unanswered question is refused', () => {
  const after2 = () => node('report.js', 'after', shop.root, '--lang', 'en'), ask = a => writeFileSync(data('questions.tsv'), verdictRow('AC-02', 'Does the mobile app import shelves?', 'keep the route, add a permission', 'remove the route', a));
  ask('');
  assert.match(before2().out, /Your answer is needed[\s\S]*mobile app import shelves/);
  assert.match(node('report.js', 'status', shop.root).out, /waiting for the user/);
  writeFileSync(data('after-verdicts.tsv'), verdictRow('AC-02', 'PASS', '', 'ShelfAppService.cs:19 permission added'));
  const refused = after2();
  assert.equal(refused.code, 2);
  assert.match(refused.out, /AC-02: marked fixed, but the user has not answered/);
  ask('yes');
  assert.equal(after2().code, 0);
});
