# ABP Framework and ASP.NET Boilerplate / Zero

Read this when the digest names either one. "Tried" = run against a small ABP 8.3.2 application; everything else: check it in the project's version.

| | ABP Framework (`Volo.Abp.*`) | Boilerplate / Zero (`Abp.*`) |
|---|---|---|
| App service routes | `/api/app/...` | `/api/services/app/{Service}/{Method}` |
| Closed by | `[Authorize]` | `[AbpAuthorize]`, `[AbpMvcAuthorize]`; open: `[AbpAllowAnonymous]` |
| CRUD base class | `CreatePolicyName` … empty = follows the class attribute only | `CreatePermissionName` … same |
| Tenant header | `__tenant` | `Abp.TenantId` |
| Grants | `AbpPermissionGrants`, by role **name** | `AbpPermissions`, by role id |
| Default admin | `admin` / `1q2w3E*`, used silently when the seeder gets no email and password | `admin` / `123qwe`; seeding runs at every start |
| Template keys | `StringEncryption:DefaultPassPhrase` missing = the public default | JWT `SecurityKey` = `<Project>_C421AAEE0D114E9C`: anyone can sign a login |
| Settings sent to every visitor | `isVisibleToClients: true` → `/api/abp/application-configuration` | `VisibleSettingClientVisibilityProvider` → `/AbpUserConfiguration/GetAll` |
| Audit log leaves out | successful GETs (`IsEnabledForGetRequests`); parameters over 2,000 characters are stored **empty** | calls without login (`IsEnabledForAnonymousUsers` is off by default); there is no URL or status |

"Not in the audit log" therefore never proves that nobody calls a route.

## Traps
**`[RemoteService(false)]` is not a lock (tried).** On an app service *class* it works. On a *method* it removes only the `/api/app` route: with `UseConfiguredEndpoints()` or `MapControllerRoute`, `/{Service}/{Method}` still runs it, by GET too. On a *controller* or its actions it changes nothing. The scanner lists these as NOT-HIDDEN. To close one method use `[NonAction]` on a controller, move it out of the app service, or close all of them (tried: every such route answers 404, the others keep working):
```csharp
public class RemoveHiddenActions : IApplicationModelConvention
{
    public void Apply(ApplicationModel app)
    {
        foreach (var controller in app.Controllers)
            foreach (var action in controller.Actions.Where(IsHidden).ToList())
                controller.Actions.Remove(action);
    }
    private static bool IsHidden(ActionModel a) =>
        (a.ActionMethod.GetCustomAttribute<RemoteServiceAttribute>()
         ?? a.Controller.ControllerType.GetCustomAttribute<RemoteServiceAttribute>()) is { IsEnabled: false };
}
// host module: Configure<MvcOptions>(o => o.Conventions.Add(new RemoveHiddenActions()));
```
Before adding it, list every action it removes. An attribute that never worked may sit on a route that a screen uses: that one needs the attribute removed and a real permission instead. If a front end needs the route but internal callers need the method without the check, keep two methods: a checked one with the old route, and an inner one that is not an action.

**Role names cross tenants.** ABP looks up a role's grants by name in the *current* tenant. If a header, domain or route resolver runs before `CurrentUserTenantResolveContributor` (look for `TenantResolvers.Insert`), an `Admin` of tenant A who sends `__tenant: B` gets the grants of B's `Admin`. Where anyone can open a tenant, that is anyone. Test: a user of A calls a protected route with B's header; expected 403. Fix without touching the resolvers: replace `RolePermissionValueProvider` in `AbpPermissionOptions.ValueProviders` with a subclass whose two `CheckAsync` methods return no grant (tried) when the user's tenant (`principal.FindTenantId()`) differs from `ICurrentTenant.Id`. First ask whether platform staff work inside tenants with their role. In Boilerplate the tenant comes from the login; look for an own session class, `AbpSession.Use` and `SetTenantId` with a value from the request.

**Default roles.** Everyone who registers gets every role with `IsDefault`. A default role with grants plus open registration (`/api/account/register`, also with another tenant's header) hands out those grants. The same goes for a sign-up that assigns a role itself (partner, supplier, courier): list what that role may do, tenant and user management above all.

**Settings.** `SetGlobalAsync` / `ChangeSettingForApplicationAsync` write for the whole platform. Behind a plain `[Authorize]`, any customer or tenant changes the payment key, SMS gateway or mail server of everyone. Split it: platform settings for platform admins, tenant settings for that tenant's staff. Return `***` instead of a stored key; a form that sends `***` back must keep the old value, and `null` deletes it. If the screen only needs to know "live or test", return that flag.
A secret as the *default value* in a `SettingDefinition` is a secret in the source. Put the new value in the configuration first, then empty the default, or the feature stops.

**Permission names.** A constant whose text differs from the defined name (`CMSKit.X` / `CmsKit.X`) locks everyone out or is never granted. Compare the constants used in `[Authorize]` and `IsGrantedAsync` with the definitions.

**Default admin accounts.** Disable them (inactive, lockout on, new security stamp, tokens revoked), do not delete them: the seeder does not see a deleted `admin` and creates a new one with the default password. Then make the seeder skip when no email and password were given, and find who calls it at every deployment.

**Without tenants.** Check `MultiTenancyConsts` / `UseMultiTenancy()`, and ask whether tenants are really used: the template switches them on. No tenants: "any signed-in user" means "anyone" as soon as registration is open, and ownership checks (AC-03) are the only wall between customers. A hand-made separation by `CompanyId`, `BranchId` or `StoreId` is a tenant: its value comes from the login, never from the request.
