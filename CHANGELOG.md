# Changelog

This project follows [Semantic Versioning](https://semver.org).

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
