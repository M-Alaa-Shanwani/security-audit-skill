# Read-only Queries for the DBA (ABP audit logs)

Hand these to the DBA, or run them only against a **restored local copy** the user explicitly provided. Never against the live database. Adjust `@From`/`@To`. All are `SELECT` only; add `WITH (NOLOCK)` only on a copy.

```sql
DECLARE @From datetime2 = '2026-11-01', @To datetime2 = '2026-12-31';

-- 1. Non-browser tooling hitting the API
SELECT CAST(ExecutionTime AS date) Day, BrowserInfo, COUNT(*) Requests,
       MIN(ExecutionTime) FirstSeen, MAX(ExecutionTime) LastSeen
FROM AbpAuditLogs
WHERE ExecutionTime BETWEEN @From AND @To
  AND (BrowserInfo LIKE '%curl%' OR BrowserInfo LIKE '%python%' OR BrowserInfo LIKE '%PowerShell%'
       OR BrowserInfo LIKE '%Go-http%' OR BrowserInfo LIKE '%sqlmap%' OR BrowserInfo LIKE '%nuclei%'
       OR BrowserInfo IS NULL OR LEN(BrowserInfo) < 30)
GROUP BY CAST(ExecutionTime AS date), BrowserInfo ORDER BY Day;

-- 2. Anonymous requests that changed something and succeeded (AC-01 exploited)
SELECT HttpMethod, Url, COUNT(*) Hits, MIN(ExecutionTime) FirstSeen, MAX(ExecutionTime) LastSeen
FROM AbpAuditLogs
WHERE ExecutionTime BETWEEN @From AND @To AND UserId IS NULL
  AND HttpMethod IN ('POST','PUT','DELETE','PATCH') AND (HttpStatusCode IS NULL OR HttpStatusCode < 400)
GROUP BY HttpMethod, Url ORDER BY Hits DESC;

-- 3. Payload markers in action parameters (traversal, webshells, command/template injection, SSRF)
SELECT TOP 500 l.ExecutionTime, l.ClientIpAddress, l.UserName, l.TenantId, l.Url, l.HttpStatusCode,
       LEFT(a.Parameters, 300) ParamsPreview
FROM AbpAuditLogActions a JOIN AbpAuditLogs l ON l.Id = a.AuditLogId
WHERE l.ExecutionTime BETWEEN @From AND @To
  AND (a.Parameters LIKE '%../%' OR a.Parameters LIKE '%..\\%' OR a.Parameters LIKE '%..[%]2F%'
       OR a.Parameters LIKE '%.aspx%' OR a.Parameters LIKE '%.php%' OR a.Parameters LIKE '%.asa%'
       OR a.Parameters LIKE '%.cshtml%' OR a.Parameters LIKE '%web.config%' OR a.Parameters LIKE '%appsettings%'
       OR a.Parameters LIKE '%whoami%' OR a.Parameters LIKE '%&&%' OR a.Parameters LIKE '%<script%'
       OR a.Parameters LIKE '%@(%' OR a.Parameters LIKE '%{{%' OR a.Parameters LIKE '%127.0.0.1%'
       OR a.Parameters LIKE '%webhook.site%' OR a.Parameters LIKE '%UNION%SELECT%')
ORDER BY l.ExecutionTime;

-- 4. Logins with default / admin accounts (AU-12)
SELECT l.ExecutionTime, l.TenantName, l.UserName, l.ClientIpAddress, l.BrowserInfo, l.Url, l.HttpStatusCode
FROM AbpAuditLogs l
WHERE l.ExecutionTime BETWEEN @From AND @To AND l.UserName IN ('admin','administrator','root')
ORDER BY l.ExecutionTime;

-- 5. OTP / login bursts (AU-10, RL-01)
SELECT CAST(ExecutionTime AS date) Day, Url, ClientIpAddress, COUNT(*) Attempts
FROM AbpAuditLogs
WHERE ExecutionTime BETWEEN @From AND @To
  AND (Url LIKE '%Otp%' OR Url LIKE '%Verification%' OR Url LIKE '%Login%' OR Url LIKE '%connect/token%')
GROUP BY CAST(ExecutionTime AS date), Url, ClientIpAddress HAVING COUNT(*) > 50 ORDER BY Attempts DESC;

-- 6. Accounts and tenants created in the window (attacker accounts, fake stores)
SELECT u.CreationTime, u.TenantId, u.UserName, u.Email FROM AbpUsers u
WHERE u.CreationTime BETWEEN @From AND @To ORDER BY u.CreationTime;
SELECT t.CreationTime, t.Name FROM SaasTenants t   -- or AbpTenants
WHERE t.CreationTime BETWEEN @From AND @To ORDER BY t.CreationTime;

-- 7. Permission grants changed (privilege escalation)
SELECT l.ExecutionTime, l.UserName, l.TenantName, l.ClientIpAddress, l.Url
FROM AbpAuditLogs l WHERE l.ExecutionTime BETWEEN @From AND @To AND l.Url LIKE '%permission-management%' AND l.HttpMethod = 'PUT';

-- 8. Entity changes during a suspicious session (damage) — set the session window and tenant
SELECT ec.ChangeTime, ec.ChangeType, ec.EntityTypeFullName, ec.EntityId, l.UserName, l.Url
FROM AbpEntityChanges ec JOIN AbpAuditLogs l ON l.Id = ec.AuditLogId
WHERE ec.ChangeTime BETWEEN @From AND @To   -- narrow to the session
ORDER BY ec.ChangeTime;

-- 9. Do audit logs contain secrets? (LG-08) — count only, do not select values
SELECT COUNT(*) RowsWithSecrets FROM AbpAuditLogActions
WHERE Parameters LIKE '%"password"%' OR Parameters LIKE '%"code"%' OR Parameters LIKE '%"otp%';

-- 10. Requests from non-CDN IPs (origin bypass) — compare against your CDN ranges
SELECT ClientIpAddress, COUNT(*) Requests, MIN(ExecutionTime) FirstSeen, MAX(ExecutionTime) LastSeen
FROM AbpAuditLogs WHERE ExecutionTime BETWEEN @From AND @To
GROUP BY ClientIpAddress ORDER BY Requests DESC;
```

Note: Parameters text may contain customer data and secrets; the DBA should export only the columns needed and keep exports access-controlled.

```sql
-- 11. Who calls one route (before closing it). Successful GETs are usually not logged, so "nobody" is not proof
SELECT LEFT(BrowserInfo, 60) Client, HttpMethod, HttpStatusCode, COUNT(*) Hits, MAX(ExecutionTime) LastSeen,
       CASE WHEN UserId IS NULL THEN 'visitor' WHEN TenantId IS NULL THEN 'platform' ELSE 'tenant' END Who
FROM AbpAuditLogs WHERE ExecutionTime BETWEEN @From AND @To AND Url LIKE '%/api/app/xxx/yyy%'
GROUP BY LEFT(BrowserInfo, 60), HttpMethod, HttpStatusCode, CASE WHEN UserId IS NULL THEN 'visitor' WHEN TenantId IS NULL THEN 'platform' ELSE 'tenant' END;

-- 12. Changes made inside a tenant by a user of another tenant (customers shopping elsewhere appear too: look at admin routes)
SELECT TOP 200 l.ExecutionTime, u.UserName, u.TenantId UserTenant, l.TenantId RequestTenant, l.HttpMethod, l.Url
FROM AbpAuditLogs l JOIN AbpUsers u ON u.Id = l.UserId
WHERE l.ExecutionTime BETWEEN @From AND @To AND l.HttpMethod <> 'GET' AND l.HttpStatusCode < 400
  AND u.TenantId IS NOT NULL AND (l.TenantId IS NULL OR l.TenantId <> u.TenantId) ORDER BY l.ExecutionTime DESC;

-- 13. Roles that every new account receives, and how many permissions they carry
SELECT r.TenantId, r.Name, COUNT(*) Grants FROM AbpRoles r
JOIN AbpPermissionGrants g ON g.ProviderName = 'R' AND g.ProviderKey = r.Name AND (g.TenantId = r.TenantId OR (g.TenantId IS NULL AND r.TenantId IS NULL))
WHERE r.IsDefault = 1 GROUP BY r.TenantId, r.Name ORDER BY Grants DESC;

-- 14. Admins whose account never locks after wrong passwords
SELECT u.TenantId, u.UserName, u.IsActive FROM AbpUsers u JOIN AbpUserRoles ur ON ur.UserId = u.Id JOIN AbpRoles r ON r.Id = ur.RoleId
WHERE r.NormalizedName = 'ADMIN' AND u.LockoutEnabled = 0 AND u.IsDeleted = 0;
```

**ASP.NET Boilerplate / Zero:** `AbpAuditLogs` has `ServiceName`, `MethodName` and `Exception` (NULL = success) instead of `Url`, `HttpMethod` and `HttpStatusCode`; logins are in `AbpUserLoginAttempts` (`Result = 1` = success); the lockout column is `IsLockoutEnabled`; grants are in `AbpPermissions` (`RoleId`, `IsGranted`).

## Template for a change (written here, run by the owner)
```sql
SELECT Id FROM T WHERE <condition>;                         -- 1. preview: note the number of rows
IF SCHEMA_ID('sec_bak') IS NULL EXEC('CREATE SCHEMA sec_bak');
SELECT * INTO sec_bak.T_yyyymmdd FROM T WHERE <condition>;  -- 2. copy
DECLARE @expected int = 0, @n int;                          -- 3. fill in the number from step 1
BEGIN TRAN;
  UPDATE T SET <change> WHERE <condition>; SET @n = @@ROWCOUNT;
IF @n = @expected COMMIT; ELSE BEGIN ROLLBACK; RAISERROR('Expected %d rows, got %d. Nothing changed.', 16, 1, @expected, @n); END
-- 4. run step 1 again: 0 rows.  5. undo: from sec_bak.T_yyyymmdd.  6. permissions or settings changed: restart the application (cache)
```
