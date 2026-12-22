// Offline tests of the live checks: a small made-up API is started on this machine.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const skill = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'skills', 'security-audit');
const node = (script, args, env = {}) => new Promise(done => { const p = spawn(process.execPath, [path.join(skill, 'scripts', script), ...args], { env: { ...process.env, ...env } }); let out = ''; p.stdout.on('data', d => out += d); p.stderr.on('data', d => out += d); p.on('close', code => done({ code, out })); });
const A = 'token-' + 'a'.repeat(20), B = 'token-' + 'b'.repeat(20), GUID = '11111111-1111-4111-8111-111111111111', SETTING = 'setting-' + 'c'.repeat(20);
let root, server, url, seen = [], tries = 0;
const data = f => path.join(root, 'security-reports/data', f);
const json = { requestBody: { required: true, content: { 'application/json': {} } } };
const spec = { openapi: '3.0.1', paths: {
  '/api/books': { get: {}, post: json }, '/api/open-write': { post: json }, '/api/admin/report': { get: {} }, '/api/admin/users': { get: {} },
  '/api/orders/{id}': { get: { parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } }] }, delete: { parameters: [{ name: 'id', in: 'path' }] } },
  '/api/send-codes': { get: {} }, '/api/ping': { post: {} }, '/api/crash': { get: {} } } };

before(async () => {
  root = mkdtempSync(path.join(tmpdir(), 'demo-live-')); mkdirSync(path.join(root, 'src'), { recursive: true }); mkdirSync(path.dirname(data('x')), { recursive: true });
  writeFileSync(path.join(root, 'src/appsettings.json'), '{ "ConnectionStrings": { "Default": "Server=(LocalDb)\\\\MSSQLLocalDB;Database=X" } }');
  server = createServer((q, r) => {
    const who = q.headers.authorization, p = q.url.split('?')[0]; seen.push(`${q.method} ${q.url}`);
    const say = (s, t = '{}', h = {}) => { r.writeHead(s, h); r.end(t); };
    if (p === '/swagger/v1/swagger.json') return say(200, JSON.stringify(spec));
    if (p === '/api/abp/application-configuration') return say(200, JSON.stringify({ setting: { values: { 'Shop.CourierApiKey': SETTING, 'Shop.Color': 'blue', 'Shop.CaptchaSiteKey': 'public-one', 'Abp.Identity.Password.RequiredLength': '6' } } }));
    if (p === '/login') return say(++tries > 8 ? 429 : 400);
    if (p === '/api/books' && q.method === 'GET') return say(200, '[]', { 'Access-Control-Allow-Origin': q.headers.origin || '*', 'Access-Control-Allow-Credentials': 'true' });
    if (p === '/api/open-write') return say(415);
    if (p === '/api/crash') return say(500, 'System.NullReferenceException: x\n   at Shop.Books.Get() in C:\\src\\Books.cs:line 5');
    if (p === '/API/ADMIN/REPORT') return say(200, '[]');
    if (!who) return say(401);
    if (p === '/api/admin/users') return say(200, '[]');
    if (p === '/api/admin/report') return say(403);
    if (p === `/api/orders/${GUID}`) return say(200, '{"total":5}');
    if (p === '/api/orders/mine') return say(who.endsWith(A) ? 200 : 404);
    say(404);
  });
  await new Promise(ok => server.listen(0, '127.0.0.1', ok)); url = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); rmSync(root, { recursive: true, force: true }); });

test('refuses anything that is not this machine, and asks about the database', async () => {
  for (const u of ['https://example.com', 'http://192.168.1.5:5000', 'http://localhost.example.com', 'http://127.0.0.1@example.com']) { const r = await node('live.js', [root, '--url', u, '--test-db']); assert.equal(r.code, 64, u); assert.match(r.out, /this machine/); }
  const r = await node('live.js', [root, '--url', url]); assert.equal(r.code, 64); assert.match(r.out, /--test-db/); assert.equal(seen.length, 0);
});

test('refuses when the settings point to a database on another server', async () => {
  const f = path.join(root, 'src/appsettings.json'), old = readFileSync(f, 'utf8');
  writeFileSync(f, '{ "ConnectionStrings": { "Default": "Server=203.0.113.9;Database=X;Password=MadeUp88x" } }');
  const r = await node('live.js', [root, '--url', url, '--test-db']); writeFileSync(f, old);
  assert.equal(r.code, 2); assert.match(r.out, /appsettings\.json/); assert.doesNotMatch(r.out, /MadeUp88x|203\.0\.113/); assert.equal(seen.length, 0);
});

test('finds what is open, what a customer can reach and whose records leak', async () => {
  writeFileSync(data('live-owned.tsv'), `/api/orders/${GUID}\n/api/orders/mine\n`);
  const r = await node('live.js', [root, '--url', url, '--test-db', '--login', '/login'], { LIVE_TOKEN_A: A, LIVE_TOKEN_B: B });
  assert.equal(r.code, 0, r.out); const t = readFileSync(data('live.tsv'), 'utf8');
  assert.match(t, /^open\tGET \/api\/books\t200/m); assert.match(t, /^open\tPOST \/api\/open-write\t415/m);
  assert.match(t, /^protected\tGET \/api\/admin\/report\t401/m); assert.match(t, /^protected\tPOST \/api\/books\t401/m);
  assert.match(t, /^bypass\tGET \/API\/ADMIN\/REPORT\t200/m);
  assert.match(t, /^customer\tGET \/api\/admin\/users\t200/m); assert.doesNotMatch(t, /^customer\tGET \/api\/admin\/report/m);
  assert.match(t, new RegExp(`^other-owner\\tGET /api/orders/${GUID}\\t200`, 'm')); assert.doesNotMatch(t, /^other-owner\tGET \/api\/orders\/mine/m);
  assert.match(t, /^error-detail\tGET \/api\/crash/m); assert.match(t, /^cors\t/m); assert.match(t, /^login-limit\t.*\t429\t.*9/m);
  assert.match(t, /^secret-setting\tGET \/api\/abp\/application-configuration\t200\t.*Shop\.CourierApiKey \(28/m); assert.doesNotMatch(t, /Shop\.Color|SiteKey|RequiredLength/);
  for (const s of [A, B, SETTING]) assert.ok(!t.includes(s) && !r.out.includes(s));
});

test('sends nothing that could change data', () => {
  assert.ok(!seen.some(s => /^(DELETE|PUT|PATCH)/.test(s) || /send-codes|POST \/api\/ping/.test(s)), seen.join('\n'));
  assert.match(readFileSync(data('live.tsv'), 'utf8'), /^not-tried\tPOST \/api\/ping/m);
});

test('a live result counts as tested only for the same code', async () => {
  writeFileSync(path.join(root, 'BookAppService.cs'), 'public class BookAppService : ApplicationService\n{\n    public void Get() { }\n}\n');
  await node('scan.js', [root, '--no-deps']);
  await node('live.js', [root, '--url', url, '--test-db']);
  writeFileSync(data('verdicts.tsv'), 'AC-01\tPASS\t\tlive.tsv: admin routes answer 401\t\t\t\t\tproved\n');
  const basis = async () => { const r = await node('report.js', ['before', root, '--allow-missing', '--lang', 'en']); assert.equal(r.code, 0, r.out); return [readFileSync(data('before.tsv'), 'utf8').split('\n').map(l => l.split('\t')).find(c => c[0] === 'AC-01'), r.out]; };
  const [row, out] = await basis(); assert.equal(row[2], 'PASS'); assert.equal(row[10], 'tested'); assert.match(out, /Confirmed by a test or by reading: \d+%/);
  writeFileSync(path.join(root, 'BookAppService.cs'), 'public class BookAppService : ApplicationService\n{\n    public void Get2() { }\n}\n');
  assert.equal((await basis())[0][2], 'MANUAL');
});
