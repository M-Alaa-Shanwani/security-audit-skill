---
name: security-audit
description: Audits a project's security against 100 controls (OWASP Top 10, ASVS, API Top 10), writes Arabic or English reports and an HTML dashboard, then fixes approved findings and re-checks them. Use for any request to check, audit, review or fix the security of a project, find vulnerabilities or leaked secrets, analyse an attack or server logs, or add lasting security rules and warnings. Arabic triggers - افحص الأمان، شغل سكيل الأمان، فيه ثغرات، سد الثغرات، احنا تحت هجوم، المشروع اتهكر. Best on ABP / ASP.NET Core + Angular; works on other stacks.
argument-hint: "[deep | full | fix | quick | diff [base] | logs <path> | guard]"
---

# Security audit

Scripts do the scanning, scoring and report writing. You do only what needs judgement. Every extra call re-sends the whole conversation, so batch reads and keep outputs short. An audit takes roughly 15 calls; `deep` adds about one call per 25 KB of code that has to be read.

`SK` = this skill's folder. `P` = the project root: the folder that holds the code, also when that is a subfolder the user named. Reports go to `P/security-reports/`.

| Argument | Do |
|---|---|
| none | Audit → reports → ask once what to fix. Say in the delivery that `deep` also reviews every method |
| `deep`, or the user wants details, every method, or "check it properly" | Audit including the method review (step 3) |
| `full` | `deep`, then fix every CODE batch without asking for approval again (the user chose this); questions still wait for an answer |
| `fix` | Continue from existing reports: fix approved or all batches |
| `quick` | Step 1, then `report.js before --allow-missing` |
| `diff [base]` | Review only what the current branch changes: see Diff below |
| `logs <path>`, or the user reports an attack and gave logs | [references/incident.md](references/incident.md) |
| `guard` | [references/guardrails.md](references/guardrails.md) |

**Always first:** `node SK/scripts/report.js status P`. If it shows an unfinished run, continue from there instead of rescanning.

## Rules
- Until the user approves fixes (or typed `full`/`fix`), create files only in `security-reports/`.
- Never connect to a database, run migrations or call a live server. What needs that is an action for the team.
- Never add bots, CI workflows, scheduled jobs or hooks (Dependabot, Renovate…) unless the user asked for that one by name or confirmed it; `full` and "all" do not cover them.
- Never print secret values. Read code with `scan.js read` (it masks them), never `cat` a config file.
- Do not load other skills or start subagents. Do not hand-write reports. Read whole files only when `scan.js next` hands them to you or a guard has to be followed to its end.
- Read the project's code through `scan.js read` and `scan.js next` only: they record what was read, and the report refuses a PASS on access, login, money or uploads whose cited lines were never read.

## Audit
1. **Scan** (about 10 s): `node SK/scripts/scan.js P`. It prints a digest: verdicts already made, endpoint exposure, and evidence for the controls you must judge. A repeat run re-checks only what changed since the last audit.
2. **Look closer, in one or two calls:** `node SK/scripts/scan.js read P OrderAppService.cs:120-170 AuthController.cs:40-90 …` (file names are enough; without a range you get the first 120 lines; one call shows about 300 lines and lists what it left out, so ask for the method, not the file). Spend them on: problems the team already wrote down, OPEN writes, LOGIN-only admin work, by-id reads, login/OTP/reset, payment confirmation, totals, uploads, the host module pipeline. Hints per topic: [references/judge.md](references/judge.md).
3. **Method review** (`deep` and `full` only; otherwise skip to 4). A pattern shows that a guard exists, not that it works; this step reads the code.
   - `node SK/scripts/scan.js methods P` lists every method an outsider can reach, forgotten ones, endpoints that come from packages, and guards that may not guard. Follow each of those guards to its end first.
   - `node SK/scripts/scan.js next P` prints the next pack of code: methods with what they call, then the sensitive files (login, tokens, payment, orders, uploads) in full. After each pack append one line per method to `data/methods-review.tsv`: `Key  Decision  Severity  Why (file:line)  Control`. Repeat until it says DONE. Stopping early is allowed; the report then names what was not reviewed.
   - Decision: `ok` protected and you saw how · `public` open on purpose, and why that is normal · `fix` a hole (severity, file:line and control ID required) · `ask` only the team knows, for example whether a mobile app still calls it. What to ask of each method: judge.md, "Methods".
   - Several methods with one cause are one finding; put it in the verdict of its control as well.
4. **Write the verdicts** to `P/security-reports/data/verdicts.tsv` in a single write, one tab-separated line per "To judge" ID:
   `ID  Status  Severity  Evidence  Impact  Fix  FixType  Batch  Confidence`
   - Status `PASS|PARTIAL|FAIL|MANUAL|N/A`; Severity `Critical|High|Medium|Low` for FAIL/PARTIAL only; Evidence = `file:line` + a few words; FixType `CODE|MANUAL|BOTH`.
   - PASS and N/A need only ID, status and evidence. Impact and Fix: one short plain sentence each, in the user's language.
   - Batches: 1 secrets, 2 login, 3 access/input/uploads, 4 money, 5 web, 6 packages/logging.
   - Not looked at → `MANUAL` with evidence `Not reviewed in this pass`. Never guess a PASS: it needs a named control at a location (judge.md).
   - The report prints what each PASS rests on: tested, file read in full, cited lines read, or pattern only. `tested` needs Confidence `proved` and the test file named in the evidence.
   - The digest also lists what the scanner decided by pattern. Where the code says otherwise, add a line for that ID; yours wins.
   - Code that is not in the repository (missing DTOs, services, manifests) → `MANUAL`, naming what is missing.
   - Extra jobs for people go in `data/manual.tsv`: `Priority(today|week|planned)  Action  Finding  Owner  Where  DoneWhen`. A MANUAL verdict with a Fix becomes one automatically. If the user reports an attack but gave no logs, add: keep the IIS/CDN logs, look for new admins, unknown uploads and changed payout details; and ask for the logs.
   - **Questions** go in `data/questions.tsv`: `Controls  Question  IfYes  IfNo  Answer`. Write one for every fix that could stop something working and whose answer is not in the code: do staff without the admin role use the console? does the released mobile app call this method or send this field? does a partner, webhook or job use this route? are there old accounts without a confirmed email? One plain question each, in the user's language, naming the screen or feature; IfYes/IfNo say what the fix will do in each case. Leave Answer empty.
5. **Reports:** `node SK/scripts/report.js before P --lang ar|en`. It validates the file, then writes report 1, report 3 (team actions) and the dashboard, and prints a summary. If it says a PASS was not accepted, read those lines and run it again.
6. **Deliver:** open the dashboard (`Start-Process` / `open` / `xdg-open`), paste the printed summary in the user's language, and ask one question: which batches to fix (offer "all"). Say that fixes go to a new branch with local commits, nothing is pushed. If there are open questions, ask them in the same message. Stop there unless `full`.

## Fix (after approval)
Read [references/fix.md](references/fix.md) once: it lists the patterns and the breakages to avoid.
1. Uncommitted user changes? Ask before touching them. Create branch `security/fix-<date>`.
2. **Unanswered questions come first**, also with `full` and "fix all": ask them all together (AskUserQuestion when available) and wait. Write each reply in the Answer column of `questions.tsv` and build the fix on it. If a new one appears while fixing, add it, go on with the fixes that do not depend on it, and ask before touching the ones that do. No reply → leave that control open; `report.js after` refuses a PASS on it.
3. For each approved batch: read all its code windows in one call → failing test where tests exist → edit, siblings included → build and run the related tests once (`… 2>&1 | tail -15`) → commit only the files you changed (never `security-reports/`), message `fix(security): <what> (<IDs>)` → append the results to `data/after-verdicts.tsv` (same columns). Because each batch is committed and recorded, a run stopped by a usage limit resumes with `status`.
4. `node SK/scripts/scan.js verify P --deps` (offline: without `--deps`), then `node SK/scripts/report.js after P --lang ar|en`. A PASS that the scanner contradicts is refused automatically.
5. Deliver as above. State plainly what is still open, what the team must do, that nothing protects production before deployment, and what to test by hand. Fixing only some batches is a normal result; `fix` continues later. Then offer `guard` in one line.

## Diff (before a merge or pull request)
`node SK/scripts/check-changes.js --diff <base>` (default base: `origin/master` or `origin/main`), then `git diff <base>...HEAD --stat` and read the changed parts that touch login, permissions, money, files or settings. In scope: what the change adds, what it newly makes reachable, and **protections it removes or loosens**. Older problems get one line, not a finding. Trust the code, not the commit message. Answer in chat: findings with `file:line`, what you checked and cleared, and a merge / fix-first verdict. No reports.
