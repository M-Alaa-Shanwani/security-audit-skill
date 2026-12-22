# Changelog

This project follows [Semantic Versioning](https://semver.org).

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
