# Trying it for real

## Live check on this machine
Reading shows that a guard is there; this shows whether it stops anyone. It needs a yes from the user on each point first, because a developer copy often still talks to the real database:
1. The application runs on this machine and they started it. Do not start it yourself.
2. Its connection string points to a **test database on this machine**. `live.js` also refuses when the settings name another server.
3. SMS, email and payment are off or in test mode.

`node SK/scripts/live.js P --url http://localhost:<port> --test-db`
- `--spec <path>` when the API description is not at `/swagger/v1/swagger.json`.
- `--login /connect/token --client-id <id>` tries 30 wrong passwords for an account that does not exist, to see the limit. For a JSON login add `--login-json` instead of the client id.
- What a customer can reach: the user sets `LIVE_TOKEN_A` and `LIVE_TOKEN_B` in their own terminal, tokens of two ordinary **test** customers. Never ask for a token in the chat.
- Whose record is it: write GET addresses of customer A's records (order, address, invoice, photo) into `data/live-owned.tsv`, one per line. B and a visitor must be refused.

It sends reads, and for writes only a body of the wrong type, so no method that changes data runs. Everything else is listed as `not-tried` and stays a matter of reading the code.

| Result | Means |
|---|---|
| `other-owner` | someone else's record was handed out: FAIL AC-03, High |
| `secret-setting` | every visitor receives a key or password with the application settings: FAIL XS-04, Critical. Only its name and length are kept |
| `bypass` | another spelling of the address skips the login: FAIL |
| `customer` | an ordinary customer gets in: compare with what the method is for |
| `open` | no login needed. Normal for the storefront, login and signed callbacks |
| `login-limit` | how many guesses are possible. The limit may count by address, so behind a proxy the real server can differ |
| `cors`, `error-detail`, `headers` | how it answers here. Development often shows more than production: check the production settings too |

Use it in the verdicts as evidence: `live.tsv: <request> <status>` with Confidence `proved`. It counts as tested only while the code is unchanged, so run it again after the fixes. A clean result covers what was asked, nothing more.

## Server
The audit does not connect to servers. Give the user `SK/scripts/server-check.ps1` to run on the Windows server as administrator; it only reads, and writes `server-check.txt`: updates, open ports, firewall, Remote Desktop, TLS, IIS sites, folder rights, script files in the web folder. They look it over and give you the file. Then:
- Set the verdicts of OP-02, OP-04, OP-05, CR-01, CF-03, CF-09, CF-11, FU-01, FU-02 with evidence `server-check.txt: <line>`. `INFO` and `UNKNOWN` lines are no PASS.
- Script files in `wwwroot` that nobody knows → [incident.md](incident.md) first.
- Changes on the server are actions for the team. It cannot see backups, the WAF, the hosting panel or a firewall in front of the server: ask about those.
