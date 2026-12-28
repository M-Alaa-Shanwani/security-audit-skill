# Judging hints (read the part you need)

**PASS needs a named control.** Finish this sentence before writing PASS: "safe because <control> at <file:line> does <what> before <the effect>, on every path that reaches it." These do not count: a well-known library is used; another route is guarded; the check runs after the data was loaded or saved; the check is behind a setting that is off or empty by default; the error branch lets the request through; a safe call next to an unsafe one; "I found no caller". Cannot name it → FAIL, PARTIAL or MANUAL with what is missing.

**Follow a guard to its effect.** Finding the `if` is half the work. For each login, permission or payment guard check: which exact value does the caller really send, and does it match, letter case included (client id, role, scope, header)? Which setting turns it on, and what is its value in production? What happens to a caller who does not match: refused, or simply not checked? Can the same effect be reached by another grant type, client, route or method? A guard on a value that no caller ever sends is dead code: FAIL.

**Four questions** before a finding is written, each answered with a `file:line`:
1. *Is it there?* The code does this today, not only its comment, name or an old version.
2. *Does it run in production?* Dev tools, tests and code nothing can switch on do not count. A real secret counts wherever it lies.
3. *Who gets there?* Name the person: visitor, customer, limited staff, partner. An admin doing admin work is not an attacker; staff limited to one task are, for everything beyond it. Follow every route, not only the first.
4. *What do they gain* that they could not do before? A missing second layer is no hole when the first one stops this attack and you read it.

Drop a finding only because of a protection you found and read, never because "the framework probably handles it". Internal-only or admin-only lowers the severity; it does not remove the finding.

**Settings together.** Two harmless settings can switch a protection off between them. For each guard, write down every setting its condition reads, then try the combinations a real server could have: which one skips the check, or leaves another route to the same data? Look at values overridden by a later file or environment variable, empty or zero limits, and a feature that is off while its route still answers. A switch that says plainly what it disables is not a finding unless production uses it.

**Before login.** List what a visitor can reach without an account and ask what needs to be there. Anything that parses files, calls a paid service, or does heavy work before login, and that no visitor screen uses, belongs behind login.

**Severity.** Critical = no login needed (or any customer) and decisive damage: accounts, money, all customers' data, valid production secrets. High = crosses a real boundary (customer → admin, one customer → another). Medium = needs extra conditions. Low = headers, cookie flags, verbose errors, enumeration alone. Decide it from two things: how hard it is to do, and the worst it leads to. Between two levels take the lower; doubt belongs in Confidence, not in Severity. "Only if several assumptions hold" is never High.

**Confidence** (last column): `proved` = a test or run showed it, `traced` = input, path, control (or its absence) and effect all read in code, `pattern` = scanner match only.

**Search by what the code does, not by its name.** "No match for `Refund`" is not "no refund". Before N/A or "not found", look once more for the action itself: who sends a code, gives out a token, writes a balance, builds a file path, switches tenant, reads a key from the settings. Endpoints also hide in Razor page handlers, minimal APIs, hubs and controllers without the usual suffix.

**Problems already written down** (known issue, FIXME) come first: a test that asserts wrong behaviour in payment, orders or login is usually a real hole.

**Endpoint labels.** OPEN = no attribute and no check seen in the method, its base classes, conventions or the service it calls. `?` = overrides a framework method that may carry its own attribute. IN-METHOD = checks the current user inside. DELEGATED = only calls protected ABP services. LOGIN = any signed-in customer passes, so it is not protection for admin work.

**Methods** (`scan.js next`). For each one ask:
1. Who may call it, and who should? No permission is normal for storefront reads, login, OTP and signed callbacks. It is not normal when its neighbours need one, when it writes, costs money or lists people.
2. Is it still used? A method no screen calls is still reachable. Old login, register, reset, test, import and "temp" methods usually miss the newer checks: close it, or `ask` when a mobile app may use it.
3. Whose record is it? Take the owner from the signed-in user, never from an id, file name or token in the request. A file name or path saved from the request and trusted later as proof of ownership is a hole.
4. Which request fields end up saved, in a query, in a file path, in a message? Column and sort names passed to dynamic LINQ need an allowlist. Caller text inside an SMS or email link lets an attacker send phishing from your name.
5. What comes back? Entities, staff names, costs, other people's phone numbers, different answers for known and unknown accounts.
6. What does it do on error, on repetition, and twice at the same moment?

**Endpoints from packages.** Framework account and identity modules add register, login and password-reset routes that no file in the repository shows. Each one must follow the project's own rules (proved phone or email, limits, lockout) or be switched off.

**Access.** A storefront legitimately has open reads, cart, login/register/OTP and signed gateway callbacks. Findings: open writes/deletes/uploads, open calls that cost money (AI, maps, SMS), by-id reads without an owner filter, open reads that return private or cost data (`Cost`, purchase counters in public product lists). `IsActive`/draft content returned to visitors is a leak too.

**Login.** Look for older parallel paths: a hardened new login next to a legacy one that skips lockout, limits or confirmation is the usual hole. OTP needs CSPRNG, ≥ 6 digits, ≤ 10 min, a wrong-try limit, single use and a send limit. A code generated or compared in the browser is no check. When an old path confirms an email by code, it must also drop a password set before the email was proved. Registering with someone else's unconfirmed email and later merging accounts = takeover. So is linking a customer record to a login only because the email or phone is equal: the address must be proved, and a record that already has an owner must not change hands.

A login in two steps breaks at the seam. Ask: (1) Where does step two take the user from? Only from something the server signed or stored in step one, never a name, id or phone in the request. (2) Can the token endpoint still be called with the password alone? A code checked by the browser, or by a route that only answers "correct", protects nothing: the server must remember the verified code and use it up when it issues the token. (3) Does every path that signs in after a code (`SignInAsync`, own tokens) refuse deleted, inactive and locked accounts? `PasswordSignInAsync` does that, the others do not. (4) Is there a counter per account besides the one per address, does it survive another tenant header, and do 50 requests at once get past it? In-memory counters start again at each restart and count per server. (5) Can the code come back in an answer, perhaps through a "test gateway" setting that somebody may change?

**Money.** Every request field is attacker-controlled. Paid status needs signature + amount + currency from the gateway. VAT, shipping, options and discount must be recomputed. When an unpaid order is reused on a second checkout, its lines must be replaced together with its total; otherwise a buyer keeps expensive items at the price of a cheap cart. `if (used < limit) used++` races; a distributed lock released before the unit of work commits still races.

State the invariant and look for the path that breaks it: value is conserved (lines = total = amount paid), a token or coupon is used once, a counter never drops below zero, a status only moves forward. Try each step skipped, repeated, reordered, and with the cart or price changed in between. Check every writer of the same balance, stock or status, including refunds, retries and jobs.

**Logic** (`scan.js logic`). The code does what it says; the question is whether it says the right thing.
1. *Write the rule first*, before reading the writers, from the names, the screens, the texts and the documents: "a request is paid only when the gateway confirms this amount for this product". A rule read off the code always holds. Nobody can tell the rule from the outside → `ask`, not a guess.
2. *Read every writer*, and the readers that act on the value. One writer that checks and one that does not is the usual hole: the admin screen, an import, a job, a retry, an old route, a second API version.
3. *Try to break it*, each with a concrete request: skip a step · repeat it · go backwards · do two at the same moment · change the cart, plan, price or date in between · use the id of somebody else · send zero, a negative number, a huge number, another currency, an empty list, a date in the past · stop half way and see what stays.
4. *Follow the value to its effect.* A price sent by the caller is harmless when the handler that gives the goods compares it with the stored price, and a hole when it only checks "paid". Read that handler, also across an event or a job.
5. *Look at the numbers and conditions themselves:* `<` or `<=`, `&&` or `||`, the wrong variable, a missing `!`, percent of a percent, rounding per line or per total, integer division, local time or UTC, an early `return` before the write or after it, an `else` that is missing, an exception swallowed after half the work.
6. *Who approves whom?* The one who asks may not approve, a limit counts per person and not per request, and a role hands out only what it has itself.

A finding needs the request, the lines, and what the person gains. "Not checked in this method" and "not atomic" in the listing are hints: the check may sit in the caller, in a filter, or in a database constraint; look there before you write `broken`. A rule broken in a way that gains nobody anything is a bug: put it in the report as Low, or leave it out.

**Parts that need their own questions.** Look only at those the project has.
- *SignalR / WebSocket:* is the hub itself protected, and each method that joins a group? A client that names its own group or user id listens to others.
- *OpenIddict / OAuth:* exact redirect addresses, PKCE for apps and SPAs, no password grant for clients that do not need it, refresh tokens that end after a password change, scopes checked by the API and not only issued.
- *Payment callbacks:* signature over the raw body, compared in constant time; the same event twice; an event for another order, amount or currency; the browser's return page never marks an order as paid.
- *Payment key in an app or page:* a client that talks to the gateway with the server's key gives that key to everybody who has the client. The server creates the payment session and hands out only that.
- *AI features:* text from customers or documents can steer the model. What it can call or read must be limited to what that customer may do; its answer is untrusted when shown as HTML or put into a query; a spending limit per user.
- *Multi-tenant:* tenant taken from the login, never from the request; caches, files, jobs and exports carry the tenant too.
- *Firebase, storage buckets, maps keys:* the rules decide, not the key. Rules that are not in the repository → MANUAL.
- *Server-side requests to an address from outside* (image from URL, webhook test): allowlist, no internal addresses, checked again after redirects.
- *Two at once:* the same coupon, refund, stock or code from two requests in the same second.

**States that end.** For each thing that grants access (session, refresh token, API key, one-time code, invite, share link, role, membership) ask what ends it: logout, password change, role removed, account disabled or deleted, expiry. Then look for a reader that does not notice: a token that still carries the old role, a cached permission, an open SignalR connection, a queued job, a second login path. An invite checks again that its sender may still invite, takes the role from the stored invite and not from the request, and works once. How long the old state survives decides the severity; a short-lived access token that ends by itself is normal, say how long.

**The second id.** A check on the main record does not cover the others named in the same request: address of an order, attachment of a message, parent category, target wallet, warehouse. Each one is loaded for this caller before it is linked.

**Addresses, caches, files.** A link in a mail (reset, confirm, invite) built from the request's `Host` or `X-Forwarded-Host` sends the token to whoever chose that header: it must come from the settings, or `AllowedHosts` must be a real list. A cache key carries everything the answer depends on: tenant, user, role, language. An export or report obeys the same permission and filter as the screen, and so does the download of the finished file.

**Same cause elsewhere.** A hole is rarely alone. Search for the same helper, the same missing filter, the same copied block, the other handlers of the class and the other callers of the method. A hit counts only when the same attacker reaches it and nothing stops it there; note the line that protects the others. After a fix from git history: does it cover every caller, or only the one that was reported?

**What the project promises.** README, API documents and comments often state a rule ("only the owner can cancel", "codes work once"). Take the rules about access and money and look for one path that breaks each. The rule is a claim to test, not evidence.

**Uploads.** Extension taken from the client name (`.aspx`, `.html`, `.svg`) is FAIL; image re-encoding is strong evidence for PASS. ID photos or invoices under `wwwroot` are FAIL for CR-02/FU-02. Check delete and copy paths, not only upload.

**Web.** `frame-ancestors` alone is not a CSP (PARTIAL). `[innerHTML]` is sanitized by Angular; `bypassSecurityTrustHtml` is not. Named rate-limit policies protect only endpoints that carry them (`EnableRateLimiting`/`RequireRateLimiting`): check login, OTP and anonymous writes one by one. Rate limits keyed by `RemoteIpAddress` behind a proxy count the proxy, not the visitor. Also check who escapes the limiter: signed-in callers on login and code routes, the same path with a trailing slash or other case, and the package login routes.

**Input.** Raw SQL with `SqlParameter` and names from code is PASS. ABP validates DTO attributes automatically; missing lengths on public DTOs is Low/Medium.

Exact wording of one control: `grep -n -A6 '^\*\*AU-13' SK/references/controls.md`. Non-.NET stacks: [other-stacks.md](other-stacks.md).
