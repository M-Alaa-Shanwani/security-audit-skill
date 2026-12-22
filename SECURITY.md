# Security Policy

If you find a vulnerability in this skill, such as a secret value printed in a report or unsafe handling of a file path, do not open a public issue. Report it through [GitHub Security Advisories](https://github.com/M-Alaa-Shanwani/security-audit-skill/security/advisories/new).

Do not include real secrets, reports or private code in the report.

## Design
- The scanner writes only to `security-reports/` in the audited project.
- It does not contact the audited site or its database. The package check runs `dotnet list package` and `npm audit` or `yarn audit`, which contact their package registries.
- Secret values are masked in its output.
