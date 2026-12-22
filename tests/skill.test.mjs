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
