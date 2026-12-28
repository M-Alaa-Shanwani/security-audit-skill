# Security Control Catalog

Audit every control below. Mapping columns: **Top10** = OWASP Top 10 2025, **ASVS** = OWASP ASVS 5.0 chapter, **API** = OWASP API Security Top 10 2023.

Format per control: requirement → how to check → PASS when.

---

## AC — Access Control (Top10 A01, ASVS V8, API1/API3/API5)

**AC-01 Deny by default.** Every API endpoint requires authentication unless explicitly marked public.
- Check: global fallback/default auth policy; list endpoints marked anonymous/public and justify each.
- PASS when: a global "require authenticated" policy exists AND every anonymous endpoint is intentionally public (login, register, password reset, health).

**AC-02 Role/permission checks on the server.** Privileged actions (admin, delete, approve, export, user management) check role or permission server-side.
- Check: admin controllers/routes have role/policy attributes or middleware; compare with Angular route guards — each guarded page's API must be protected too.
- PASS when: every privileged endpoint has a server-side role/permission check.

**AC-03 Object-level authorization (IDOR / BOLA).** When a request takes an ID (`/orders/{id}`, `?userId=`), the server verifies the current user owns or may access that object.
- Check: read handlers that load by ID; look for a filter by current user/tenant or an explicit ownership check.
- PASS when: every by-ID read/update/delete is scoped to the caller. One unscoped handler = FAIL.

**AC-04 No mass assignment.** Request models cannot set fields the user must not control (role, isAdmin, ownerId, price, balance, tenantId).
- Check: endpoints bind directly to database entities, or DTOs containing sensitive fields.
- PASS when: dedicated input DTOs with only allowed fields are used.

**AC-05 Multi-tenant isolation** (if multi-tenant). Every query is filtered by tenant from the token, never from client input. Permissions of a role count only in the user's own tenant: a tenant header sent by a signed-in user must not change them ([abp.md](abp.md)).
- PASS when: global query filter or enforced tenant scoping exists.

**AC-06 CORS is restrictive.** Allowed origins are an explicit list; no wildcard with credentials; no reflecting the Origin header.
- PASS when: explicit origin allowlist per environment.

**AC-07 Function-level protection of hidden endpoints.** Swagger/OpenAPI UI, debug, metrics, hangfire/admin dashboards, actuator endpoints are disabled or protected in production.
- PASS when: each is environment-gated or requires auth.

**AC-08 No maintenance, test, or integration operations exposed as API.** One-off and internal operations — backfills, regenerators, "Ensure…ForAll…", seeders, migrations, `test-*`/`*Test*` endpoints, wrappers around hosting panels (Plesk, cPanel, DNS), encryption helpers, AI/LLM proxies — are not reachable from the internet, or require host-admin permission.
- Check: list endpoint/service names containing `Test|Debug|Backfill|Regenerat|Ensure|Seed|Migrat|Fix|Sync|Plesk|Cli|Command|Encrypt|Decrypt|Internal|Admin`. Each must be host-admin only, or not exposed.
- Methods that are only *marked* internal (`[RemoteService(false)]`) count as exposed until a request to their default route answers 404.
- PASS when: none are anonymous or tenant-level accessible. Any anonymous one = Critical.

**AC-09 Full anonymous-endpoint inventory.** Produce the complete list of endpoints reachable without login (from code: controllers, minimal APIs, auto-exposed services, hubs) and justify each. This list is an appendix of the report.

---

## AU — Authentication & Session (Top10 A07, ASVS V6/V7/V9, API2)

**AU-01 Password storage.** Passwords hashed with a slow adaptive algorithm (Argon2id, bcrypt, scrypt, PBKDF2 ≥ 600k iterations SHA-256). Never MD5/SHA1/SHA256-alone/encryption/plaintext.
- PASS when: the hashing code uses one of the approved algorithms (ASP.NET Identity's PasswordHasher V3 counts).

**AU-02 Brute-force protection.** Login, OTP, password reset, and registration are rate-limited and/or lock the account after repeated failures.
- PASS when: lockout or rate limiting is configured AND applied to those endpoints.

**AU-03 Password policy.** Minimum length ≥ 8 (≥ 12 recommended), max length ≥ 64, checks against breached/common passwords recommended. No forced composition rules required.
- PASS when: minimum length ≥ 8 enforced server-side.

**AU-04 MFA available for privileged accounts.** Admins can or must use a second factor.
- PASS when: MFA exists for admin roles. Otherwise FAIL (High if admin panel is internet-facing).

**AU-05 JWT validation** (if JWT). Signature, issuer, audience, lifetime validated; algorithm pinned (no `none`); signing key ≥ 256 bits and not in source; short access-token lifetime (≤ 15–60 min) with refresh tokens.
- PASS when: all validation flags are on and key comes from secret storage.

**AU-06 Token/session storage in the browser.** Session tokens in `HttpOnly; Secure; SameSite` cookies preferred. Tokens in `localStorage` = PARTIAL (XSS can steal them) unless strong CSP is in place.
- PASS when: HttpOnly cookies, or memory storage with refresh via HttpOnly cookie.

**AU-07 Logout and revocation.** Logout invalidates the server-side session/refresh token; refresh tokens rotate and can be revoked; password change revokes other sessions.
- PASS when: server-side invalidation exists.
- Disabling an account, removing a role and changing a password end what is already open: sessions, refresh tokens, cached permissions, live connections.

**AU-08 Secure password reset.** Reset tokens are random (≥ 128 bits), single-use, expire ≤ 1 hour; response does not reveal whether the email exists.
- PASS when: all four hold.
- The link is built from a configured address, not from the `Host` or `X-Forwarded-Host` of the request.

**AU-10 Custom login flows have the same protections as password login.** OTP / magic-link / phone / social / custom OAuth grant types: attempt counter per user and per code, lockout or backoff, code ≥ 6 digits from a CSPRNG, expiry ≤ 5–10 min, single use, invalidated after N wrong attempts, rate limit on the "send code" endpoint.
- Why: frameworks apply lockout to the built-in password flow only. A 4–6 digit code with no attempt limit is brute-forced in minutes.
- PASS when: all of the above are in the custom handler itself (not assumed from the framework).

**AU-12 No default or shared admin credentials.** No account uses a framework-default email/password (ABP: `admin` / `admin@abp.io` / `1q2w3E*`), and tenant/store creation never assigns a fixed or default admin password — it generates a random one or forces set-password via email link. Admin accounts have lockout enabled.
- Check: seed contributors, tenant-creation code (`CreateAsync(... adminEmail, adminPassword)`), constants like `"1q2w3E*"`, `IdentityDataSeedContributor.AdminPasswordDefaultValue`; `LockoutEnabled = false` on created users.
- Live data part (how many accounts still have the default) is MANUAL — give the DBA the query, never run it yourself.

**AU-13 Identity ownership at registration.** Self-registration cannot claim an email/phone the user does not own: email/phone confirmation required before the account is trusted (`RequireConfirmedEmail`/`RequireConfirmedPhoneNumber`), reserved domains (the company's own domain) blocked, host-level (platform) self-registration disabled unless intended, one identity per email per tenant.
- PASS when: confirmation is enforced before sign-in or before privileged actions.

**AU-14 Login identifiers.** Login endpoints accept only the intended identifier (email/phone/username) — not internal user IDs or other alternate lookups that make enumeration easier.

**AU-15 Step-up for sensitive changes.** Changing password, email, phone, payout/bank details, payment-gateway settings, or permissions requires re-authentication (current password/OTP) and notifies the owner.

**AU-10, second part.** The code is enforced by whatever issues the token or cookie: the token endpoint refuses a password alone for accounts that need a code, and the second step knows the user from the first one, not from the request.

**AU-11 Token lifetimes.** Access tokens ≤ 1 hour (8+ hours = PARTIAL), refresh tokens rotate and are revocable; long-lived refresh tokens (30+ days) only for mobile with rotation.

**AU-09 No user enumeration.** Login/register/reset return the same message for unknown user and wrong password.

---

## IN — Injection & Input Handling (Top10 A05, ASVS V1/V2, API8)

**IN-01 SQL injection.** All database queries use parameters or ORM; no string concatenation/interpolation of user input into SQL.
- Check: raw SQL APIs, stored procedure calls built from strings, dynamic `ORDER BY`/column names.
- PASS when: zero concatenated queries with untrusted input; dynamic identifiers come from an allowlist.

**IN-02 Server-side input validation.** Every endpoint validates type, length, range, format of input (DTO validation attributes, FluentValidation, zod/joi/class-validator).
- PASS when: validation exists on all write endpoints and invalid models are rejected automatically.

**IN-03 Command / code injection.** No user input reaches shell execution, `eval`, dynamic code compilation, or template engines unescaped.

**IN-04 Path traversal.** File paths built from user input are normalized and confined to a base directory; file names are not trusted.

**IN-05 SSRF.** Server-side HTTP requests to user-supplied URLs use an allowlist of hosts and block internal/metadata IPs (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254.169.254).

**IN-06 Unsafe deserialization.** No `BinaryFormatter`, no polymorphic type handling from untrusted JSON (`TypeNameHandling.All/Auto`), no `pickle`/`yaml.load` on user data, no Java native deserialization of input.
- Web Forms / .NET Framework: ViewState MAC on, no fixed `machineKey` in the repository (a known key turns ViewState into code execution).

**IN-07 XML (XXE).** XML parsers disable DTD/external entities.

**IN-08 NoSQL / LDAP / header injection.** Queries to Mongo, LDAP, or HTTP headers/redirect URLs built from input are sanitized or parameterized.

**IN-09 Open redirect.** Redirects after login/logout use local URLs only or an allowlist.

**IN-10 Template injection (SSTI).** User-editable content (CMS pages, email templates, product descriptions) is never compiled/evaluated as a template: no runtime Razor (`RazorLight`, `RazorEngine`, `Engine.Razor`, `CompileRenderAsync`), Scriban/Liquid/Handlebars with user-controlled templates and unrestricted model access. Attack probe: `@(6*7)`, `{{7*7}}`.

**IN-11 Injection into generated files and external commands.** Values written into generated files (`robots.txt`, `sitemap.xml`, `web.config`, nginx/DNS/hosting configs) or passed to CLIs/hosting-panel APIs are validated against a strict format (e.g. hostname regex) — newlines, `&`, `|`, `;`, `"`, `..`, `<`, `>` rejected. Test values: `a && echo test`, `example.com" & hostname & "`, a value with a new line followed by an extra directive.
- Excel and CSV exports: a cell from user input that starts with `=`, `+`, `-`, `@` or a tab is written as text, otherwise it runs as a formula on the computer of the employee who opens it.

**IN-12 Path traversal variants.** Any file name/path from input — including on **delete** and **copy** operations (`oldFileName`, `fileName`, `path`) — is reduced to `Path.GetFileName`, or resolved with `Path.GetFullPath` and checked to start with the base folder. Must defeat: `../`, `..\`, URL-encoded `..%2F`, `....//`, absolute paths `C:\`, device names `CON`, mixed `x.txt\..\shell.aspx`.

---

## XS — Frontend / XSS (Top10 A05, ASVS V3)

**XS-01 No unsafe HTML sinks.** No `bypassSecurityTrust*`, `innerHTML` binding with untrusted data, `dangerouslySetInnerHTML`, `v-html`, `document.write`, `eval`, `new Function`, `ElementRef.nativeElement.innerHTML`.
- PASS when: none exist, or each use is justified and the input is sanitized server-side (e.g. DOMPurify/HtmlSanitizer).

**XS-02 Output encoding on the server.** Server-rendered views (Razor, templates, emails, PDFs) encode output; no `Html.Raw` / `|safe` on user data.

**XS-03 Content Security Policy.** A CSP header is sent without `unsafe-inline` / `unsafe-eval` for scripts (Angular production builds support this; nonces/hashes allowed).
- PASS when: strict CSP present. CSP with `unsafe-inline` scripts = PARTIAL.

**XS-04 No secrets in frontend.** Frontend bundles/environment files contain no API secret keys, DB strings, private keys. Public keys (Maps key restricted by referrer, public Stripe key) are allowed. Settings that the framework sends to every visitor count as frontend.

**XS-05 Third-party scripts.** CDN scripts use Subresource Integrity (`integrity=`) or are self-hosted.

---

## CR — Cryptography & Data Protection (Top10 A04, ASVS V11/V12/V14)

**CR-01 HTTPS everywhere.** HTTPS redirection and HSTS (`max-age` ≥ 1 year) in production; no plain HTTP API URLs in production config.

**CR-02 Sensitive data encrypted at rest** where required (national IDs, card data, health data): column or disk encryption with keys outside the DB.

**CR-03 Approved algorithms.** No MD5/SHA1 for security purposes, no DES/3DES/RC4/ECB mode; AES-GCM or equivalent; random values for tokens from a CSPRNG (`RandomNumberGenerator`, `crypto.randomBytes`), never `Math.random()` / `new Random()`.

**CR-04 TLS certificate validation not disabled.** No `ServerCertificateCustomValidationCallback = (...) => true`, `rejectUnauthorized: false`, `verify=False`.

**CR-06 No crypto-as-a-service endpoints.** No API encrypts, decrypts, signs, or hashes arbitrary input for the caller (`/encrypt`, `/test-encryption`, `/sign`). Such an endpoint is an oracle: attackers produce valid encrypted/signed values (tokens, settings) or decrypt stolen ones.

**CR-05 Sensitive data minimization in responses.** APIs do not return password hashes, tokens, internal IDs of other users, or full entities when a subset is needed (API3 excessive data exposure).

---

## CF — Security Misconfiguration (Top10 A02, ASVS V13, API8)

**CF-01 Secrets not in source control.** No passwords, connection strings with passwords, API keys, JWT keys, private keys in repo files (`appsettings*.json`, `.env`, `web.config`, `environment.ts`, CI YAML, Docker files).
- PASS when: secrets come from environment variables / secret store (Key Vault, AWS Secrets Manager, User Secrets in dev) and `.gitignore` excludes `.env*`.
- Note: if found, also check git history — rotation is required, deleting the file is not enough.

- Also check: **commented-out** connection strings (`//"Default": ...`) count — they are still in the repo; **git history** (`git log -p -S'Password=' --all`); build/publish leftovers committed to git (`publish/`, `bin/*.config`); docs, worklogs, README and markdown notes that paste keys.
- A repo is only as private as its least careful collaborator, fork, CI log or laptop. If the remote is GitHub/GitLab, assume leaked secrets are compromised: they must be **rotated**, not just deleted.

**CF-09 No secret files in public web folders.** Nothing in a folder the server serves statically (`wwwroot/`, `public/`, `static/`, `src/assets/`, `dist/`) contains credentials: service-account JSON (Firebase Admin SDK, Google Cloud: `"type": "service_account"` with `"private_key"`), `.pem`/`.pfx`/`.p12`, `.env`, `appsettings*.json`, database backups (`.bak`, `.sql`).
- Why: `UseStaticFiles()` / nginx / IIS serve every file there to anonymous users — e.g. `https://api.example.com/service-account.json`. Full Firebase admin access means attackers can read/write all Firestore data, send push notifications to all users, and manage auth users.
- PASS when: no such files under served folders. FAIL = Critical.

**CF-10 Shared infrastructure blast radius.** List every distinct database server/IP and cloud project referenced across the audited repos. If one credential or server is shared by many projects, one leaked repo compromises them all — report it as a cross-project finding.

**CF-11 Production config contains no dev leftovers.** Production CORS origins, OAuth redirect URIs, and allowed return URLs contain no `localhost`, `127.0.0.1`, `http://` origins, or wildcard subdomains you do not control.

**CF-02 Security headers.** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` or CSP `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, server banner removed (`Server`, `X-Powered-By`).

**CF-03 Production error handling.** No stack traces, exception messages, or developer exception pages in production; generic error responses (ProblemDetails without details).

**CF-04 Debug off in production.** Debug/development mode flags, verbose logging, source maps on public hosts disabled.

**CF-05 Cookie flags.** All auth cookies `Secure`, `HttpOnly`, `SameSite=Lax/Strict`.

**CF-06 CSRF protection** (if cookie auth). Anti-forgery tokens or SameSite=Strict plus custom header check on state-changing requests.

**CF-07 Default credentials / sample accounts removed.** No seeded admin/admin, test users, or default passwords in seed data that ships to production. Framework defaults count: ABP `admin@abp.io` / `1q2w3E*` (see AU-12).

**CF-08 Container & server hardening.** Containers run as non-root; base images pinned and current; no unnecessary ports; `web.config`/nginx disable directory listing.

---

## RL — Resource Limits & Abuse (Top10 A06, API4/API6)

**RL-01 Global rate limiting.** API has rate limiting per IP/user (framework middleware, gateway, or WAF).
- PASS when: configured in code or proven in infra config. Infra-only → MANUAL with what to check.

**RL-02 Request size limits.** Max body size, max JSON depth, max file size set.

**RL-03 Pagination limits.** List endpoints cap `pageSize`; no unbounded "get all".

**RL-04 Business-flow abuse.** Sensitive flows (signup, OTP/SMS send, coupon, checkout) have anti-automation (rate limit, CAPTCHA, per-user quota).

**RL-05 Timeouts.** Outbound HTTP calls, DB commands, and regex on user input have timeouts (ReDoS protection).

---

## FU — File Upload (ASVS V5)

**FU-01 Type validation by content.** Allowlist of extensions AND content/magic-byte check; reject executables, `.html`, `.svg` unless sanitized.
- The **saved** extension comes from the validated type, never from the client file name. `Guid + Path.GetExtension(file.FileName)` = FAIL (it saves `<guid>.aspx`).
- Must reject: `.aspx .ashx .asmx .asa .asp .cshtml .vbhtml .config .php .phtml .jsp .exe .dll .bat .ps1 .html .htm .svg .xml`, double extensions (`x.aspx.jpg`), `%00` / null byte, `;` (`x.aspx;.jpg`), trailing dots/spaces.
**FU-02 Storage outside web root** with server-generated file names; served with `Content-Disposition: attachment` or correct content type and `nosniff`.
**FU-03 Size and count limits** enforced server-side.
**FU-04 Malware scanning** for user-shared files (MANUAL if done in infra).
**FU-05 Every upload, replace, and delete endpoint requires authorization** for the target object (brand, category, store theme, CMS picture, profile photo, cart attachment…). Upload endpoints are the most commonly forgotten.
**FU-06 Upload folders cannot execute code.** If uploads must live under the web root, the web server is configured to never execute scripts there (IIS: remove handlers / `<handlers accessPolicy="Read">` + request filtering on the uploads folder; nginx: no PHP/FastCGI location for it). Infra part → MANUAL with the exact config to verify.

---

## BL — Business Logic & Payments (Top10 A06, API6)

Automated scanners miss these; attackers love them. Read the handlers.

**BL-01 Payment confirmation is server-verified.** An order becomes "paid" only after the server verifies the payment with the gateway (server-to-server status call, or webhook with signature verification). The client cannot send `paymentId`/`invoiceId`/`isPaid`/"free order" values that mark an order paid. Webhook/callback endpoints verify signatures (HMAC) and amounts.

**BL-02 Prices and totals computed server-side.** Unit prices, discounts, shipping, tax, and totals are recalculated from the database; client-sent amounts are ignored. Quantities must be positive integers within limits.

**BL-03 State transitions are server-controlled.** Customers cannot set order status, payment status, refund status, or approval flags. Allowed transitions are enforced per role (state machine).

**BL-04 Coupons and promotions.** Only authorized roles create coupons; value/percentage caps; expiry within a sane window; per-user and global usage limits enforced atomically; coupon codes are not guessable.

**BL-05 Money movement endpoints.** Wallet top-ups, refunds, balance transfers, supplier payouts are permission-protected, idempotent (idempotency key), amount-validated, audited, and cannot target another tenant's/user's wallet.

**BL-06 Payout / bank / gateway settings.** Changes to payout accounts, supplier codes, IBAN, payment-gateway credentials and shipping-provider credentials require owner-level permission + step-up auth (AU-15), are audited, and notify the owner by email/SMS. Anonymous access = Critical.

**BL-07 Self-service resource creation.** Creating tenants/stores/demo stores/workspaces is authenticated or protected by CAPTCHA + rate limits + email verification; created tenants never get default admin passwords (AU-12).

**BL-08 Race conditions.** Single-use resources (coupons, gift cards, OTPs, stock, balance) are consumed atomically (DB constraint, row lock, or optimistic concurrency) so parallel requests cannot double-spend.

---

## SC — Supply Chain & Integrity (Top10 A03/A08, ASVS V15)

**SC-01 No known vulnerable dependencies.** Dependency audit shows no Critical/High vulnerabilities in production dependencies.
- Record the command, counts by severity, top packages.
- PASS only when every package set was audited. No connection, no lock file or a failed restore → MANUAL, naming what is missing.

**SC-02 Lock files committed.** `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, `packages.lock.json` or pinned versions; CI installs with `npm ci`.

**SC-03 Framework support.** Runtime and framework versions are still supported (not end-of-life). E.g. .NET versions out of support, Angular versions out of LTS, Node EOL.

**SC-04 CI/CD security.** Pipeline secrets stored in the CI secret store; third-party actions pinned to a version/SHA; no `pull_request_target` running untrusted code.
- Outside text (pull request title, branch name, comment) reaches a script only through `env:`, never as `${{ }}` inside `run:` or `script:`. `pull_request_target` and `workflow_run` never check out pull request code. `permissions:` lists what the job needs, not `write-all`.

**SC-05 Automated security scanning** in CI (Dependabot/Renovate, SAST like CodeQL/Semgrep, secret scanning). Optional: its absence is the owner's decision (MANUAL), not a finding to fix.

---

## LG — Logging, Monitoring & Error Handling (Top10 A09/A10, ASVS V16)

**LG-01 Security events logged.** Login success/failure, lockout, access denied (401/403), password change/reset, admin actions, validation failures at scale.
**LG-02 No sensitive data in logs.** Passwords, tokens, full card numbers, OTPs, Authorization headers not logged.
- Includes framework diagnostics: e.g. `IdentityModelEventSource.ShowPII = true` / `LogCompleteSecurityArtifact = true` writes full JWTs into logs — must be off in production.

**LG-07 No anonymous log-write endpoints.** Endpoints that write logs/telemetry/audit rows from client input require authentication and rate limiting, and take user/tenant IDs from the token — never from the request body (otherwise attackers flood the DB and forge entries in other users' names).

**LG-08 No secrets in audit logs.** Framework audit logs that store request parameters (ABP `AbpAuditLogActions.Parameters`, request-logging middleware) exclude passwords, OTP codes, tokens, card data — via `[DisableAuditing]` on those DTO properties/methods or ignored-types config.

**LG-09 Real client IP recorded.** Behind a CDN/WAF/reverse proxy, the app logs the real client IP (`CF-Connecting-IP` / `X-Forwarded-For` via `ForwardedHeadersOptions` with **KnownProxies/KnownNetworks set to the CDN's ranges** — clearing them lets anyone spoof their IP). User-Agent is recorded too.

**LG-10 Detection of attack tooling.** Alerts or at least reports on: non-browser user agents (`curl`, `python-requests`, `PowerShell`, `Go-http-client`) hitting authenticated APIs, bursts of 4xx, many OTP/login failures, anonymous successful writes, new admin/host-level accounts.

**LG-03 Log injection prevention.** Structured logging (message templates) rather than concatenating user input into log lines.
**LG-04 Centralized logs and alerting.** Logs shipped off the server; alerts on spikes in 401/403/500 or login failures. Usually MANUAL.
**LG-05 Fail securely.** Exceptions in auth/authorization code deny access (fail closed); no empty `catch` blocks around security checks; global exception handler exists.
**LG-06 Audit trail.** Who changed what and when for sensitive records (users, roles, money, permissions).

---

## Infra & Operations (mostly MANUAL — list them so a human checks)

**OP-01 WAF / DDoS protection** in front of public apps (Cloudflare, Azure Front Door, AWS WAF).
**OP-02 Database not publicly reachable**; app uses a least-privilege DB user (no `sa`/`root`/`db_owner`).
- Code evidence counts: a connection string with a **public IP** and a SQL login (`Server=203.0.113.10,14330;User Id=...`) proves the DB port is internet-facing. Changing the port is not protection — port scanners find it. Report as FAIL (Critical when the credentials are also in the repo); the fix is firewall allowlist to app-server IPs or VPN/private network, plus password rotation.
- Never connect to the database to "verify" — evidence comes from config only.
**OP-03 Backups** exist, are encrypted, tested restore, stored separately.
**OP-04 Patch management** for OS, web server, DB.
**OP-05 Admin interfaces** (RDP, SSH, DB ports, admin panels) restricted by IP/VPN.
**OP-07 Origin locked to the CDN/WAF.** If the app is behind Cloudflare/Front Door/etc., the origin server's firewall accepts HTTP(S) only from the CDN's IP ranges (or uses Cloudflare Tunnel / authenticated origin pulls). Otherwise attackers bypass the WAF and rate limits by hitting the origin IP directly.

**OP-08 Hosting panel hardening.** Plesk/cPanel/hosting panels: admin interface restricted by IP, MFA on, panel credentials/API keys not in application code, API access limited to required commands.

**OP-06 Incident response.** A documented way to rotate all secrets and revoke all sessions quickly.
