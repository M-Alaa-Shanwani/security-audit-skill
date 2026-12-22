#!/usr/bin/env bash
# Attack-pattern scan over LOCAL log files (IIS W3C, nginx/Apache, Serilog text, CSV exports).
# Usage: bash scan-logs.sh <log-file-or-folder> [cdn-ip-prefix-regex]
#   cdn-ip-prefix-regex example for Cloudflare: '^(173\.245\.|103\.2[12]\.|141\.101\.|108\.162\.|190\.93\.|188\.114\.|197\.234\.|198\.41\.|162\.15[89]\.|104\.(1[6-9]|2[0-7])\.|172\.(6[4-9]|7[01])\.|131\.0\.72\.)'
# Read-only. Masks token/password-looking values in printed lines.

set -u
SRC="${1:?log file or folder}"; CDN_RE="${2:-}"
FILES=$( [ -d "$SRC" ] && find "$SRC" -type f \( -name '*.log' -o -name '*.txt' -o -name '*.csv' -o -name '*.json' \) || echo "$SRC" )
[ -n "$FILES" ] || { echo "no log files found"; exit 1; }

mask() { sed -E 's/((password|pwd|passwd|token|code|otp|secret|key|authorization)[^=:&" ]{0,15}["]?[=:][[:space:]]*["]?)[^&" ,;]{3,}/\1***/Ig; s/(^|[^A-Za-z0-9])(sk-|eyJ)[A-Za-z0-9._-]{8,}/\1\2***/g' | cut -c1-260; }
section() {  # section <title> <regex>
  local hits; hits=$(printf '%s\n' "$FILES" | tr '\n' '\0' | xargs -0 grep -hiE -e "$2" 2>/dev/null)
  local n; n=$(printf '%s' "$hits" | grep -c . )
  [ "$n" -gt 0 ] || return 0
  echo "=== $1  ($n lines; first 15)"; printf '%s\n' "$hits" | head -15 | mask; echo
}

echo "Log scan: $SRC   ($(printf '%s\n' "$FILES" | wc -l) files)"; echo
section "Non-browser tools / scanners (LG-10)"            'curl/|python-requests|PowerShell|WindowsPowerShell|Go-http-client|libwww|wget|sqlmap|nuclei|nikto|zgrab|masscan|httpx|feroxbuster|gobuster|dirbuster'
section "Path traversal (IN-04/IN-12)"                    '\.\./|\.\.\\|\.\.%2f|\.\.%5c|%2e%2e|\.\.\.\./'
section "Webshell / executable uploads (FU-01)"           '\.(aspx|ashx|asmx|asa|asp|cshtml|php|phtml|jsp)([^a-z]|$)|%00|\.config([^a-z]|$)'
section "Command / template injection (IN-03/IN-10/IN-11)" 'whoami|&&|%26%26|\|\||cmd\.exe|powershell -|echo [A-Z_]{4,}|@\(|\{\{|\$\{'
section "SQL injection probes (IN-01)"                    'union(\+|%20| )+select|or(\+|%20| )+1=1|waitfor(\+|%20| )+delay|sleep\(|xp_cmdshell|information_schema|--(\+|%20| )|%27'
section "SSRF probes (IN-05)"                             '127\.0\.0\.1|localhost|169\.254\.169\.254|webhook\.site|burpcollaborator|interact\.sh|oast\.'
section "Sensitive file probes (CF-09)"                   '/\.env|appsettings|web\.config|firebase[a-z-]*adminsdk|service-account|\.git/|\.bak|\.sql([^a-z]|$)|/backup|id_rsa|\.pfx|\.pem'
section "XSS / HTML injection (XS-01)"                    '<script|%3cscript|javascript:|onerror=|<a href=|%3ca%20href'
section "Admin / maintenance endpoints (AC-08)"           'ensure[A-Z]|backfill|regenerat|plesk|cpanel|[-/]cli([^a-z]|$)|encrypt|decrypt|permission-management|seed|migrat|/debug|/internal'

echo "=== Auth endpoint volume by day (AU-02/AU-10)"
printf '%s\n' "$FILES" | tr '\n' '\0' | xargs -0 grep -hiE 'connect/token|/Account/Login|Login|Otp|Verification' 2>/dev/null |
  grep -oE '20[0-9]{2}-[0-9]{2}-[0-9]{2}' | sort | uniq -c | sort -k1,1nr | head -10; echo

echo "=== Top client IPs (first IPv4 per line)"
printf '%s\n' "$FILES" | tr '\n' '\0' | xargs -0 grep -hoE '([0-9]{1,3}\.){3}[0-9]{1,3}' 2>/dev/null | sort | uniq -c | sort -k1,1nr | head -20; echo

if [ -n "$CDN_RE" ]; then
  echo "=== IPs NOT in CDN ranges (possible origin bypass, OP-07) — excluding private ranges"
  printf '%s\n' "$FILES" | tr '\n' '\0' | xargs -0 grep -hoE '([0-9]{1,3}\.){3}[0-9]{1,3}' 2>/dev/null | sort -u |
    grep -vE "$CDN_RE" | grep -vE '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.)' | head -30; echo
fi
echo "Hits are leads: confirm with timestamps, status codes and accounts, then group into sessions."
