# Fixing safely

Smallest change that closes the finding. No refactors, renames or formatting. New problems you notice are reported, not silently changed. Never invent, rotate or print a secret.

**Nothing that keeps running afterwards without a yes.** Do not add Dependabot, Renovate, CI workflows, scheduled jobs, git hooks or scanners as part of a fix, not even with `full` or "fix all". Add one only when the user asks for it by name, or says yes after you name it and what it will do (Dependabot version updates open many branches and pull requests, repeated on schedule).

## Patterns
| Finding | Change |
|---|---|
| Open endpoint | `[Authorize(XPermissions.Group.Action)]`; internal helpers: not an action at all (`[NonAction]` on a controller; in ABP `[RemoteService(false)]` on a method is **not** enough, see [abp.md](abp.md)); genuinely public (login, OTP, storefront reads) → explicit `[AllowAnonymous]` with a reason; the scanner then counts it as decided |
| Permission class not in the repository | define the new permission in a small separate class with its provider, do not guess existing members, and add "grant it to role X" to the team actions |
| By-id read | filter by `CurrentUser.Id`/customer, or require a permission; return not-found, not forbidden |
| Secret in config/code | empty value + environment variable (`ConnectionStrings__Default`); old value still needs rotation → team action |
| Default admin password | seed from configuration, otherwise a random value; existing accounts are disabled, not deleted (abp.md) |
| OTP / login | counter per account (not per tenant, one try at a time) and per address, expiry, send limit; the verified code is stored on the server and used up by the token; generic messages; same rules on every legacy path |
| Key shown in a settings screen | return `***`; `***` sent back keeps the stored value; a flag where the screen needs only "set" or "live" |
| Client address | forwarded headers only from the proxy's own ranges (`KnownNetworks`/`KnownProxies`), first in the pipeline; IPv6 counted per /64 |
| Uploaded files served from the application's domain | `nosniff`; `Content-Security-Policy: sandbox` for svg/xml/html; `attachment` for html/js; old IIS on .NET Framework: only the static file handler in the upload folder |
| Webhook | a bell, not a proof: match the stored gateway id, ask the gateway for status, amount and currency, act once, log refusals |
| VAT/price/shipping | compute from settings and database; ignore the request value |
| Coupon/stock race | atomic `ExecuteUpdateAsync(... where used < limit)` or a concurrency token, inside the same transaction |
| Upload | allowlist, content check, generated name and extension, size limit; private files outside `wwwroot` behind an authorized endpoint |
| Paths | `Path.GetFileName`, then `GetFullPath` must start with the base folder; also on delete/copy |
| Audit log | `[DisableAuditing]` on password/OTP/token fields |
| CORS / leftovers / diagnostics | explicit production origins; detailed errors and PII logging only in Development |
| Packages | upgrade direct packages; transitive ones via a pinned `PackageReference`; build and test |

## Each finding, in this order
1. **Write the invariant** in one sentence ("the lines of an order always match its total").
2. **Prove it first** where the project has tests: a test that fails on the old code for the reason you expect. If it passes, the finding or your understanding is wrong.
3. **List the siblings**: every route, service method, job and old login path that does the same thing or returns the same value, and every writer of the same state. Each one needs a line that enforces the rule. An `[Authorize]` says who may call, not whose record it is.
4. **List who uses it today**: web, admin, released mobile versions, webhooks, jobs, staff. The exact request each one sends must still work.
   - Only the attacker is refused → fix it.
   - Someone must first do a step (setting, migration, permission grant) → fix it and put the step in the team actions with what happens if it is skipped.
   - Who uses it cannot be seen in the code → question in `questions.tsv`, wait for the answer, then fix so that every caller the owner named keeps working.
   - Ask so that the owner can answer: name the route, what it does, and who seems to call it. For a mobile app do not ask for its code: ask what the person taps, step by step, until the request is sent, or for a picture of the screen. Old released versions keep calling. "I do not know" → leave it open and first log who calls it for some days.
   - A caller you cannot update must change → do not ship it; write the question for the owner. Example: a 6-digit OTP is safe when the app shows a free text field, and is a question when a released app only accepts shorter codes.
5. **Fix at the narrowest shared place** with the project's own helper, then rerun the new test and the related ones. A test that asserted the vulnerable behaviour is updated; any other failure means the fix is wrong.

A fix does not count when it blocks one payload instead of the kind of input, trusts a value the caller sends, passes on error, or relies on a guard that is switched off by a setting: open the guard and read it. Refuse the way neighbouring code refuses, and do not reveal "exists but is not yours".

If the project is open in another program or being edited, build and test in a separate clone, then apply the patch; it also avoids locked files.

## Second look
Read your staged diff once as someone who did not write it:
- Replay the attack from `challenge.tsv` on the new code, then the same attack through another route, letter case, empty value, or a second try.
- Does each line serve this finding? Take out the rest.
- Did a check, test, limit or allowlist become looser anywhere? Then it is not a fix.
- What can a caller do now that was impossible before (new route, new setting, new error text)?
- Which inputs were accepted and are refused now, beyond the attack? Each one is a change for people: a line in `effects.tsv`, or a question if you cannot see who sends it.

`effects.tsv` is for the owner, in their language: who (staff, customers, mobile app, partner), what they will notice, and the step needed before deployment. "Only the attacker is refused" is a good line once the callers are checked.

## Before you commit a batch: will it break something?
Common ways a security fix breaks production:
- **Forced admin MFA** while the admin panel has no code screen → every admin locked out. Put it behind a setting, off, and say so.
- **Protecting an endpoint** the storefront or mobile app calls anonymously. Search the front ends, themes (`.liquid`, `.js`) and mobile docs for the route first.
- **New permissions** are not granted to anyone automatically → existing admins get refused. Add "grant X to role Y" to the team actions, or grant it in the permission seeder.
- **A global FallbackPolicy** also closes framework login, localization and static endpoints. Only with a full storefront + mobile test; otherwise leave AC-01 PARTIAL.
- **Throwing after payment is confirmed** (coupon full, stock gone) → paid but order rolled back. After payment: log, never throw.
- **Strict CSP** blocks Angular's `onload` critical-CSS loader (set `inlineCritical: false`), payment forms (`form-action`), map and CDN images. Check the built `index.html`.
- **Emptying an encryption passphrase** → stored encrypted settings (SMTP) stop decrypting. Keep the same value via environment and fail fast at startup when it is missing.
- **Rate limits** that share a bucket with token refresh, or that see one proxy IP for everyone. Separate bucket; confirm the client IP first.
- **Legacy password hardening / changed response shapes** used by old mobile versions → needs the owner's decision.
- **Non-root containers** cannot bind port 80; **new framework references** can make type names ambiguous and break test projects.
- **`TempData` and Guids:** ASP.NET Core gives a text that looks like a Guid back as a `Guid`, so `TempData["x"] is string` fails and the login stops at the code page. Accept both.
- **A limit on the token endpoint** also counts refresh requests of everyone behind one address.
- **Moved files** (ID photos): old files must be moved on the server → team action.

If a fix needs a business decision, skip it, leave the control open and list the question.

## Record
A fix often changes controls in other batches (closing payout also moves BL-05): add a line for each control whose evidence changed, so the after report does not repeat an old claim. A control that also needs an unapproved batch stays PARTIAL.
The scanner re-checks secrets, configuration, packages and endpoint exposure. Business logic, ownership and file checks rest on your own re-reading, so say how you verified them. No build possible (missing SDK or packages) → say so and make "full build and tests" the first condition before merging.
Append to `data/after-verdicts.tsv`: PASS only when you verified it (build/test or re-read code); PARTIAL with what remains; keep FAIL if untouched. Write short prose for the reader in `data/after-notes.md`: verification results (commands and counts), what was not tried, conditions before deployment, questions for the owner.

A fix that may refuse real people gets a switch in the configuration (on by default) where that is cheap, so that it can be turned off without a deployment.

## Changes to live data
You write the script, a person runs it: preview with the number of rows → copy of those rows → the change in a transaction that rolls back unless the number matches → the preview again, now 0 → how to undo it. A finding that needs it stays open until the owner sends the result of the last preview. Template: end of [dba-queries.md](dba-queries.md).

## Team actions, never code
Rotating secrets ([rotation.md](rotation.md)), firewall/CDN, hosting panel, database data, applying migrations, deployment, history purge. Add extra rows to `data/manual.tsv`: `Priority(today|week|planned)  Action  Finding  Owner  Where  DoneWhen`.
