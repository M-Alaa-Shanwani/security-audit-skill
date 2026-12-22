# Guardrails: keep it secure after the audit

Installs files in the project, so list them and get a yes first. Merge into existing files, never overwrite; do not commit.

1. Copy `SK/scripts/check-changes.js` to `P/.security/check-changes.js`.
2. **AI rules:** fill `SK/templates/ai-rules.md` (`{{AUDIT_DATE}}`, `{{PERMISSIONS_CLASS}}`, `{{PROJECT_RULES}}`) and put the block, between its start/end markers, in `CLAUDE.md`, and in `AGENTS.md`, `.github/copilot-instructions.md` or `.cursor/rules/security.mdc` where they exist. `PROJECT_RULES` = 5–10 one-line rules from this project's findings and existing protections, e.g. "No FallbackPolicy: every new service needs a permission", "totals come from the server-side calculator, never from input". No secrets or internal addresses.
3. **Warning after each AI edit:** merge `SK/templates/claude-settings-hook.json` into `P/.claude/settings.json`, keeping existing hooks.
4. **Warning before each commit:** add `node .security/check-changes.js --staged` to an existing husky or git pre-commit hook; otherwise copy `SK/templates/pre-commit` to `.githooks/` and, if agreed, run `git config core.hooksPath .githooks` (each developer runs it once).
5. Optional: `SK/templates/github-workflow.yml` for pull requests.
6. Verify: `node .security/check-changes.js --self-test` prints only `ok`.

Only changed lines are checked. Secrets, SQL built from strings, disabled TLS/token checks and key files block the commit; the rest warns. A deliberate exception: `// security-ignore: RULE-ID reason` on the line. Needs Node. It catches common mistakes, so re-run the audit now and then; the repeat run only re-checks what changed.
