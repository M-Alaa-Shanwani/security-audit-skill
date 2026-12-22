# Contributing

1. Install Node.js 22+ and git, then fork and clone the repository.
2. Make the change and add a test for it in `tests/`.
3. Run `node --test tests/skill.test.mjs tests/live.test.mjs tests/frameworks.test.mjs`.

## Layout
- `skills/security-audit/SKILL.md`: the workflow Claude follows.
- `skills/security-audit/references/`: guides loaded only when needed.
- `skills/security-audit/scripts/`: scanner, reports, dashboard, guardrails.
- `skills/security-audit/templates/`: files that `guard` adds to a project.

## Rules
- Scripts use Node.js built-ins only.
- Never print a secret value, only its location.
- Never commit reports, logs, or code, names and addresses from a real project. Tests generate their own sample code.
