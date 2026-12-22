# Secret Rotation Playbook

Build the plan only from secrets actually found. For each: **what**, **where to revoke**, **who**, **what breaks**, **order**. Do not execute any step — the team does.

## Order

1. **Contain exposure that is live right now** — files in public web folders and keys in frontend bundles (anyone can fetch them this minute). Remove from the served folder / deploy a build without them, then revoke.
2. **Database credentials** for internet-reachable servers, highest privilege first (`sa`, `root`, `db_owner`), then app users.
3. **Network:** firewall the DB ports to app-server IPs / VPN only. Changing the port is not protection.
4. **Cloud / service accounts** (Firebase Admin, Google Cloud, AWS, Azure).
5. **Paid APIs** (OpenAI, SMS gateways, maps, payment) — also check their usage dashboards for abuse.
6. **Token signing material:** JWT keys, OpenIddict/IdentityServer certificates and passphrases, `StringEncryption` passphrases. Rotating signing keys logs everyone out (intended during an incident). Rotating encryption passphrases breaks decryption of stored values — plan a re-encryption step.
7. **Purge history** after rotation: `git filter-repo --path <file> --invert-paths` or BFG, force-push, ask all collaborators to re-clone, delete forks/caches you control. Secret-scanning alerts on GitHub can be resolved only after rotation.
8. **Prevent recurrence:** secrets from environment variables / secret store (Azure Key Vault, AWS Secrets Manager, Windows DPAPI-protected file, `dotnet user-secrets` in dev), `.gitignore` for `appsettings.*.local.json`, `.env*`, `*.pfx`, `*.pem`; enable GitHub secret scanning + push protection; pre-commit hook (gitleaks).

**A route that still hands out the secret comes first.** If an endpoint, a visible setting or a readable file gives the value away, deploy that fix before you rotate, or switch the route off; otherwise the new value leaks the same way. Then: new value at the provider → into the configuration → check that the old one is refused → remove it from the source.

## Where to revoke

| Secret type | Revoke / rotate at | Breaks |
|-------------|--------------------|--------|
| SQL Server login | `ALTER LOGIN [x] WITH PASSWORD = '...'` by the DBA; disable `sa` if possible | Every app/config using it — update all repos found in the cross-repo table |
| Firebase Admin SDK key | Google Cloud Console → IAM & Admin → Service Accounts → Keys → delete key, create new | Push notifications / admin calls until new key deployed |
| Google API key (`AIza...`) | Cloud Console → APIs & Services → Credentials; add HTTP-referrer / API restrictions | Maps/other calls until replaced |
| OpenAI key (`sk-...`) | platform.openai.com → API keys → revoke; check Usage | AI features until backend proxy deployed |
| JWT symmetric key | New random ≥ 256-bit key from secret store | All sessions (users re-login) |
| OpenIddict / signing certificate (`.pfx`) + passphrase | Generate new cert, new passphrase, store outside repo | All tokens |
| ABP `StringEncryption:DefaultPassPhrase` | New passphrase + migration that decrypts with old and re-encrypts | Stored encrypted settings until migrated |
| SMTP / SMS gateway keys | Provider dashboard | Email/SMS until replaced |
| TLS private key (`private-key.pem`) | Re-issue certificate, revoke old with the CA | HTTPS until new cert installed |
| GitHub/CI tokens | GitHub → Settings → Developer settings / org secrets | Pipelines |

## Checks after rotation (MANUAL, for the team)

- Old credentials rejected (DBA confirms the old password no longer works — the auditor never tests this).
- DB server failed-login log and new-login list reviewed for activity since the leak date (first commit date of the secret: `git log --diff-filter=A --format=%ad -- <file>`).
- Cloud audit logs (Firebase/GCP) reviewed for unknown service-account usage.
- Paid API usage dashboards reviewed for unknown spend.
