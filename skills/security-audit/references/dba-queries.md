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
