# Changelog

This project follows [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added
- **Logic review** (`scan.js logic`): lists every value a business rule depends on (states, money, counters, roles, owners) with all places that write it, who can reach them, and what looks odd. The audit states each rule, tries to break it, and follows the main flows from the first request to the last effect. The report has a section for it, and a business control cannot pass while its values were not reviewed.
- More secrets are found in the code and the git history and hidden in every output: GitHub fine-grained, GitLab, SendGrid, npm, Stripe restricted and temporary AWS keys, Slack webhooks, Azure storage and Service Bus keys, and a fixed ASP.NET `machineKey`. The edit and commit check knows them too.
- GitHub workflows: text from outsiders inside a command, pull request code checked out with the rights of the repository, and `write-all`.
- ViewState without a check, `ObjectStateFormatter` and `SoapFormatter`.
- Search for the same cause in other places after each finding, and questions about access that should have ended, a second id in a request, links built from the `Host` header, cache keys, exports, formulas in Excel files, and rules the documents promise.
- Log lines are treated as text written by the attacker, never as instructions.

### Fixed
- SQL built from text was reported as a pass when the call was `FromSql`, Dapper or another command class, or when the text was put together a few lines above the call. An inline `FromSql($"...")`, which EF turns into parameters, is not a finding.
- `XmlSerializer` with a type that the request names was reported as a pass, and so was a login that believes a user id in a cookie.
- "Nothing found" for injection, deserialization, file paths, redirects and login by id is a pass only when every method was read. Otherwise the report says "not reviewed".
- Roles copied from the request, home-made password hashes and own password-reset code are shown as evidence.
- The settings file of a Blazor app, which has to be public, is a finding only when it holds a secret. Generated client proxies are no longer counted as endpoints.
- A package audit that got no answer (no connection), or that covered only part of the packages, was reported as a pass. It is now "could not be decided", with the names of what was not audited. pnpm projects and projects without a lock file are named instead of skipped.
- A git history search that was cut off, failed or ran on a shallow clone was reported as clean.
- A workspace whose lock file is in a parent folder was reported as having none, and its packages were not audited.
- A solution file in a subfolder was not found, so only one project was audited. On Linux and macOS the .NET audit never ran because of quotes around the file name.
- The edit check said nothing when the path had a second spelling (short Windows names, links) or when git used another diff program.
- Reading a project no longer starts a file monitor or hook named in its own git settings.

## [1.4.0] - 2026-12-22

### Added
- ASP.NET Boilerplate / ASP.NET Zero: `[AbpAuthorize]`, CRUD permissions, template signing key, default password, own notes and queries. Before, its protected methods were listed as open.
- `references/abp.md`: traps of ABP and Boilerplate, such as role names that count in another tenant, default roles, platform settings and default admin accounts.
- Secret settings that the framework sends to every visitor, and secrets that are the default value of a setting. `live` checks the running application for them too.
- Methods that `CrudAppService` adds without a permission, methods that write platform-wide settings, and visitor addresses taken from a header anyone can send.
- Questions for logins in two steps, payment keys inside apps, and searching by behaviour instead of names. A template for data changes that the owner runs.

### Fixed
- `[RemoteService(false)]` on a method or a controller was treated as closed, and suggested as a fix. In ABP the method still answers on its default route. Such methods are now listed as reachable, with a fix that closes them.

## [1.3.0] - 2026-12-22

### Added
- `live <localhost url>`: tries the running application on this machine. Shows what is open without login, what an ordinary customer can reach, whether one customer can read another's records, whether another spelling of an address skips the login, and how many password guesses are possible. It refuses other machines and settings that name a database on another server, and sends nothing that changes data.
- `server`: a read-only script the user runs on a Windows/IIS server; the audit reads its result.
- The reports and the dashboard show how much of the compliance number was confirmed by a test or by reading.
- Questions for SignalR, OAuth, payment callbacks, AI features, multi-tenant data, storage rules and simultaneous requests.

### Changed
- The plain audit also reads the riskiest methods. Before, only `deep` read methods.

## [1.2.0] - 2026-12-22

### Added
- Helper agents where they save quota or catch mistakes: readers share the code of a large project in `deep`, a checker tries to disprove serious findings without seeing how they were found, and a reviewer who did not write the fixes checks them. Small projects get no readers.
- `guard ci`: a GitHub workflow for pull requests. A free rule check runs on every change, and an AI review only when something sensitive changed. Read-only, and installed only on request.
- `triage <file>`: checks the findings of another scanner (SARIF) against the code and sorts them into real, false alarm and unsure.
- Critical and High findings must name the attacker, the route, the protection that was looked for and the gain. The report shows who can do it.
- After a fix, the report says what changes for people and what must happen before deployment. A sensitive fix without that cannot be marked fixed.
- Answers from the owner are remembered in later audits instead of being asked again.
- The digest shows earlier security fixes from git, findings that were open last time in code that changed since, and text that tries to steer a reviewer or an AI.
- `status` names open findings whose code changed since the audit.
- Findings are also written as `data/findings.sarif`.
- Guidance on settings that disable a protection together, on what is reachable before login, and a second look at each fix.

### Changed
- `security-reports/` is kept out of git, unless the team already commits it.
- A verdict with too many columns is refused instead of losing its confidence value.

### Fixed
- Findings and verdicts that cite a `.json` or `.cshtml` file are matched to that file. Before, a changed settings file could keep its old verdict in a repeat audit.

## [1.1.0] - 2026-12-22

### Added
- `deep` mode, also part of `full`: lists every reachable method, follows what it calls, and hands out the code until each one has a decision (fine, open on purpose, needs a fix, question for the team). Sensitive files such as login, payment, orders and uploads are read in full.
- Points out forgotten methods, methods weaker than their neighbours, commented-out protection, and account or identity endpoints that come from packages.
- Points out guards that may not work: a value compared with a spelling the frontend never sends, a protection that depends on a setting, rate limits that skip signed-in users.
- Questions before fixing: when a fix could lock out staff, a mobile app or a partner, the skill asks first and builds the fix on the answer. A control with an unanswered question cannot be marked fixed.
- The report says what each pass rests on: tested, file read in full, cited lines read, or pattern only.

### Changed
- A pass on access, login, money or uploads is refused when the cited code was never read and no test is named.
- A control cannot pass while a method under it is reported as a hole.
- Code windows can be read by file name in projects without git.

## [1.0.1] - 2026-12-22

### Changed
- Dependabot, Renovate, CI workflows and hooks are added only when the user asks for them or confirms. Missing automated scanning is now a decision for the team, not a finding to fix.

## [1.0.0] - 2026-12-22

### Added
- `security-audit` skill: 100 controls, fixes in approved batches, and a second check after fixing.
- Scanner, report and dashboard scripts that use Node.js only.
- Reports and dashboard in Arabic and English.
- Branch review, log analysis, and guardrails that check changed lines after AI edits and before commits.
- Tests on Linux, Windows and macOS.
