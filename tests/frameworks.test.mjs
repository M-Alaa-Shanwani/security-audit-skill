// Offline tests for framework specifics: ABP Framework and ASP.NET Boilerplate. All names and values are made up.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const skill = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'skills', 'security-audit');
const node = (...a) => { const r = spawnSync(process.execPath, [path.join(skill, 'scripts', a[0]), ...a.slice(1)], { encoding: 'utf8' }); return r.stdout + r.stderr; };
const made = 'Made' + 'Up' + 'Setting' + '99887766', dirs = [];
function project(files) {
  const root = mkdtempSync(path.join(tmpdir(), 'demo-fw-')); dirs.push(root);
  for (const [f, t] of Object.entries(files)) { mkdirSync(path.dirname(path.join(root, f)), { recursive: true }); writeFileSync(path.join(root, f), t); }
  const out = node('scan.js', root, '--no-deps'), list = node('scan.js', 'methods', root), read = f => readFileSync(path.join(root, 'security-reports/data', f), 'utf8');
  return { root, out, list, ends: read('endpoints.txt'), methods: read('methods.tsv'), draft: id => (read('draft.tsv').split('\n').map(l => l.split('\t')).find(c => c[0] === id) || []) };
}
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })));

const HOST = `public class LibraryHostModule : AbpModule
{
    public void Init() { app.UseRouting(); app.UseConfiguredEndpoints(); }
}
`;
const abpFiles = {
  'src/Library.Host/Library.Host.csproj': '<Project><ItemGroup><PackageReference Include="Volo.Abp.AspNetCore.Mvc" Version="8.3.2" /></ItemGroup></Project>',
  'src/Library.Host/LibraryHostModule.cs': HOST,
  'src/Library.App/LoanAppService.cs': `public class LoanAppService : ApplicationService
{
    [RemoteService(false)]
    public async Task CloseAllAsync(Guid id)
    {
        await _loans.DeleteAsync(id);
    }
    [NonAction]
    public async Task ReallyInnerAsync(Guid id)
    {
        await _loans.DeleteAsync(id);
    }
    [Authorize]
    public async Task UpdateMailAsync(MailDto input)
    {
        await _settingManager.SetGlobalAsync("Library.Mail", input.Value);
    }
}
`,
  'src/Library.App/InnerAppService.cs': `[RemoteService(false)]
public class InnerAppService : ApplicationService
{
    public async Task WipeAsync(Guid id)
    {
        await _loans.DeleteAsync(id);
    }
}
`,
  'src/Library.App/AuthorAppService.cs': `public class AuthorAppService : CrudAppService<Author, AuthorDto, Guid>
{
    public AuthorAppService(IRepository<Author, Guid> r) : base(r) { }
}
`,
  'src/Library.App/ShelfAppService.cs': `public class ShelfAppService : CrudAppService<Shelf, ShelfDto, Guid>
{
    public ShelfAppService(IRepository<Shelf, Guid> r) : base(r) { CreatePolicyName = "a"; UpdatePolicyName = "b"; DeletePolicyName = "c"; GetPolicyName = "d"; GetListPolicyName = "e"; }
}
`,
  'src/Library.Host/ExportController.cs': `[RemoteService(false)]
public class ExportController : AbpController
{
    [HttpPost("export/run")]
    public async Task<IActionResult> RunExport(Guid id)
    {
        await _loans.DeleteAsync(id);
        return Ok();
    }
}
`,
  'src/Library.Domain/LibrarySettingDefinitionProvider.cs': `public class LibrarySettingDefinitionProvider : SettingDefinitionProvider
{
    public override void Define(ISettingDefinitionContext context)
    {
        context.Add(new SettingDefinition(LibrarySettings.CourierApiKey, "${made}",
            isVisibleToClients: true));
        context.Add(new SettingDefinition(LibrarySettings.PageColor, "blue", isVisibleToClients: true));
        context.Add(new SettingDefinition("Library.CaptchaSiteKey", "", isVisibleToClients: true));
    }
}
`,
  'src/Library.Host/VisitorAddress.cs': `public class VisitorAddress
{
    public string Get(HttpContext c)
    {
        return c.Request.Headers["X-Forwarded-For"].ToString();
    }
}
`,
};
let abp, fixed, boiler;
before(() => {
  abp = project(abpFiles);
  fixed = project({ ...abpFiles, 'src/Library.Host/RemoveHiddenActions.cs': `public class RemoveHiddenActions : IApplicationModelConvention
{
    public void Apply(ApplicationModel app)
    {
        foreach (var c in app.Controllers) foreach (var a in c.Actions.Where(IsHidden).ToList()) c.Actions.Remove(a);
    }
    static bool IsHidden(ActionModel a) => a.ActionMethod.GetCustomAttribute<RemoteServiceAttribute>() is { IsEnabled: false };
}
` });
  boiler = project({
    'src/Clinic.Web.Host/Clinic.Web.Host.csproj': '<Project><ItemGroup><PackageReference Include="Abp.ZeroCore" Version="9.1.0" /></ItemGroup></Project>',
    'src/Clinic.Web.Host/appsettings.json': '{ "Authentication": { "JwtBearer": { "SecurityKey": "Clinic_' + 'C421AAEE0D114E9C" } } }',
    'src/Clinic.App/VisitAppService.cs': `[AbpAuthorize]
public class VisitAppService : ClinicAppServiceBase
{
    [AbpAuthorize(PermissionNames.Pages_Visits)]
    public async Task DeleteVisitAsync(int id)
    {
        await _visits.DeleteAsync(id);
    }
    public async Task CreateVisitAsync(VisitDto input)
    {
        await _visits.InsertAsync(new Visit());
    }
    [AbpAllowAnonymous]
    public async Task SendNoteAsync(VisitDto input)
    {
        await _visits.InsertAsync(new Visit());
    }
}
`,
    'src/Clinic.App/ClinicAppServiceBase.cs': 'public abstract class ClinicAppServiceBase : ApplicationService\n{\n}\n',
    'src/Clinic.App/TenantAppService.cs': `public class TenantAppService : ClinicAppServiceBase
{
    [AbpAuthorize(PermissionNames.Pages_Tenants)]
    public async Task CreateTenantAsync(TenantDto input)
    {
        await _users.CreateAsync(admin, "123qwe");
    }
}
`,
  });
});

test('a method hidden with RemoteService(false) still counts as reachable through the default route', () => {
  assert.match(abp.ends, /^OPEN\tLoanAppService\.CloseAllAsync/m);
  assert.match(abp.methods, /^LoanAppService\.CloseAll\tOPEN\t[^\t]*NOT-HIDDEN/m);
  assert.match(abp.out, /AC-08[\s\S]*CloseAllAsync/);
  assert.doesNotMatch(abp.ends, /ReallyInner|InnerAppService/);
});
test('RemoteService(false) on a controller closes nothing', () => assert.match(abp.ends, /^OPEN\tExportController\.RunExport/m));
test('a convention that removes hidden actions closes them', () => assert.doesNotMatch(fixed.ends, /CloseAllAsync|RunExport/));

test('inherited CRUD methods without a policy are listed', () => {
  assert.match(abp.ends, /^OPEN\tAuthorAppService\.DeleteAsync/m);
  assert.doesNotMatch(abp.ends, /^OPEN\tShelfAppService/m);
});

test('a secret setting that is sent to browsers, or has its value in code, fails', () => {
  assert.equal(abp.draft('XS-04')[2], 'FAIL'); assert.match(abp.draft('XS-04')[4], /CourierApiKey/); assert.doesNotMatch(abp.draft('XS-04')[4], /PageColor|SiteKey/);
  assert.equal(abp.draft('CF-01')[2], 'FAIL');
  for (const t of [abp.out, abp.list, abp.draft('CF-01').join(), abp.draft('XS-04').join()]) assert.ok(!t.includes(made));
});

test('points out shared settings and an address anyone can choose', () => {
  assert.match(abp.methods, /^LoanAppService\.UpdateMail\tLOGIN\t[^\t]*SHARED-SETTING/m);
  assert.match(abp.list, /VisitorAddress\.cs:5/);
});

test('understands ASP.NET Boilerplate', () => {
  assert.match(boiler.out, /Boilerplate 9\.1\.0/);
  assert.match(boiler.ends, /^PERMISSION\tVisitAppService\.DeleteVisitAsync/m);
  assert.match(boiler.ends, /^LOGIN\tVisitAppService\.CreateVisitAsync/m);
  assert.match(boiler.ends, /^PUBLIC\tVisitAppService\.SendNoteAsync/m);
  assert.equal(boiler.draft('AU-12')[2], 'FAIL');
  assert.equal(boiler.draft('AU-05')[2], 'FAIL'); assert.equal(boiler.draft('AU-05')[3], 'Critical');
});
