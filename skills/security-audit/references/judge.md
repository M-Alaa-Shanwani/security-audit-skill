# Judging hints (read the part you need)

**PASS needs a named control.** Finish this sentence before writing PASS: "safe because <control> at <file:line> does <what> before <the effect>, on every path that reaches it." These do not count: a well-known library is used; another route is guarded; the check runs after the data was loaded or saved; the check is behind a setting that is off or empty by default; the error branch lets the request through; a safe call next to an unsafe one; "I found no caller". Cannot name it → FAIL, PARTIAL or MANUAL with what is missing.

**Argue the other side of each FAIL** for a moment: which guard might you have missed? Internal-only or admin-only lowers the severity; it does not remove the finding.

**Severity.** Critical = no login needed (or any customer) and decisive damage: accounts, money, all customers' data, valid production secrets. High = crosses a real boundary (customer → admin, one customer → another). Medium = needs extra conditions. Low = headers, cookie flags, verbose errors, enumeration alone. "Only if several assumptions hold" is never High.

**Confidence** (last column): `proved` = a test or run showed it, `traced` = input, path, missing control and effect all read in code, `pattern` = scanner match only.

**Problems already written down** (known issue, FIXME) come first: a test that asserts wrong behaviour in payment, orders or login is usually a real hole.

**Endpoint labels.** OPEN = no attribute and no check seen in the method, its base classes, conventions or the service it calls. `?` = overrides a framework method that may carry its own attribute. IN-METHOD = checks the current user inside. DELEGATED = only calls protected ABP services. LOGIN = any signed-in customer passes, so it is not protection for admin work.

**Access.** A storefront legitimately has open reads, cart, login/register/OTP and signed gateway callbacks. Findings: open writes/deletes/uploads, open calls that cost money (AI, maps, SMS), by-id reads without an owner filter, open reads that return private or cost data (`Cost`, purchase counters in public product lists). `IsActive`/draft content returned to visitors is a leak too.

**Login.** Look for older parallel paths: a hardened new login next to a legacy one that skips lockout, limits or confirmation is the usual hole. OTP needs CSPRNG, ≥ 6 digits, ≤ 10 min, a wrong-try limit, single use and a send limit. A code generated or compared in the browser is no check. When an old path confirms an email by code, it must also drop a password set before the email was proved. Registering with someone else's unconfirmed email and later merging accounts = takeover.

**Money.** Every request field is attacker-controlled. Paid status needs signature + amount + currency from the gateway. VAT, shipping, options and discount must be recomputed. When an unpaid order is reused on a second checkout, its lines must be replaced together with its total; otherwise a buyer keeps expensive items at the price of a cheap cart. `if (used < limit) used++` races; a distributed lock released before the unit of work commits still races.

State the invariant and look for the path that breaks it: value is conserved (lines = total = amount paid), a token or coupon is used once, a counter never drops below zero, a status only moves forward. Try each step skipped, repeated, reordered, and with the cart or price changed in between. Check every writer of the same balance, stock or status, including refunds, retries and jobs.

**Uploads.** Extension taken from the client name (`.aspx`, `.html`, `.svg`) is FAIL; image re-encoding is strong evidence for PASS. ID photos or invoices under `wwwroot` are FAIL for CR-02/FU-02. Check delete and copy paths, not only upload.

**Web.** `frame-ancestors` alone is not a CSP (PARTIAL). `[innerHTML]` is sanitized by Angular; `bypassSecurityTrustHtml` is not. Named rate-limit policies protect only endpoints that carry them (`EnableRateLimiting`/`RequireRateLimiting`): check login, OTP and anonymous writes one by one. Rate limits keyed by `RemoteIpAddress` behind a proxy count the proxy, not the visitor.

**Input.** Raw SQL with `SqlParameter` and names from code is PASS. ABP validates DTO attributes automatically; missing lengths on public DTOs is Low/Medium.

Exact wording of one control: `grep -n -A6 '^\*\*AU-13' SK/references/controls.md`. Non-.NET stacks: [other-stacks.md](other-stacks.md).
