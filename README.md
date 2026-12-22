# Security Audit Skill

A Claude Code skill that audits a project against **100 security controls** (OWASP Top 10 2025, ASVS 5.0, API Top 10), writes reports and an HTML dashboard in **Arabic or English**, fixes what you approve, and checks again.

[العربية](README.ar.md) · [Latest release](https://github.com/M-Alaa-Shanwani/security-audit-skill/releases/latest)

![Dashboard with sample data](assets/dashboard.png)

*The dashboard above shows sample data, not a real project.*

## Install

Needs Node.js and git.

```sh
npx skills add M-Alaa-Shanwani/security-audit-skill --skill security-audit --global
```

Or clone it. On Windows:

```powershell
git clone https://github.com/M-Alaa-Shanwani/security-audit-skill.git
cd security-audit-skill
.\install.ps1                         # for all your projects
.\install.ps1 -Project D:\Path\Repo   # inside one repository, for the whole team
```

On macOS/Linux, copy `skills/security-audit` to `~/.claude/skills/`.

## Use

Open Claude Code in your project, in a new session:

| Command | What it does |
|---|---|
| `/security-audit` | Audits, writes the reports, then asks what to fix |
| `/security-audit deep` | The same, and reviews every reachable method and reads the sensitive files in full. Takes longer and uses more quota |
| `/security-audit full` | `deep`, then fixes and checks again without stopping to ask |
| `/security-audit fix` | Continues fixing from existing reports |
| `/security-audit quick` | Automatic checks only |
| `/security-audit diff` | Reviews the current branch before a merge, including protections it removed |
| `/security-audit logs <path>` | Looks for attack patterns in log files |
| `/security-audit guard` | Adds rules for AI assistants and warnings on edits and commits |

If a session stops halfway, run `/security-audit` again and it continues.

## What it checks

| Area | Examples |
|---|---|
| Access | Endpoints open without login, missing permissions, reading other users' records, forgotten methods, guards that never run |
| Login | Brute force, one-time codes, password reset, default admin accounts, token validation |
| Rate limits | Global limits, login and SMS limits, request and page size, timeouts, real client IP behind a proxy |
| Money | Payment confirmation, prices from the request, coupons, race conditions |
| Input and files | SQL and command injection, path traversal, SSRF, uploads |
| Secrets | Code, configuration, git history, public folders, frontend code |
| Web | XSS, CSP, CORS, cookies, headers |
| Packages and CI | Known vulnerabilities, unsupported versions, workflow safety |
| Operations | A list for your team: firewall, backups, key rotation, WAF |

It works best on ABP / ASP.NET Core with Angular. On other stacks more of the judgement comes from Claude reading the code and less from the scanner.

## What you get

In `security-reports/`: a dashboard, a report before the fixes, a report after them, and a list of actions only people can do. These files say where the holes are, so keep them out of public repositories.

## Limits

- No tool finds every vulnerability. Controls and methods that were not reviewed are marked that way, and each pass says whether it was tested, read, or only matched by a pattern.
- Fixes go to a new branch as local commits. The skill is instructed not to push, deploy, connect to a database or call a live server.
- It does not add bots, CI workflows or hooks (such as Dependabot) unless you ask for them or confirm.
- A fix that could lock out staff, an app or a partner waits for your answer, also with `full`.
- Secret values are masked; reports name the file and line.
- The live site is protected only after you deploy the fixes and do the manual actions.

## Test

```sh
node --test tests/skill.test.mjs
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).

Some ideas on proving findings and verifying fixes were inspired by [Strix](https://github.com/usestrix/strix) (Apache-2.0) and written here in our own words.

Licensed under the [MIT License](LICENSE).
