# Installs the security-audit skill for Claude Code (needs Node.js and git).
#   .\install.ps1                      -> for all your projects (~/.claude/skills)
#   .\install.ps1 -Project D:\MyRepo   -> inside one project, so the whole team gets it through git
param([string]$Project)
$src = Join-Path $PSScriptRoot 'skills\security-audit'
$dest = if ($Project) { Join-Path $Project '.claude\skills' } else { Join-Path $HOME '.claude\skills' }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Write-Warning 'Node.js was not found: the skill needs it (https://nodejs.org).' }
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# Version 1 was 11 separate skills. Remove those copies, but only when they are really ours.
foreach ($n in 'abp','angular','business-logic','dependencies','dotnet-api','guardrails','incident-triage','infra-config','remediation','secrets') {
    $old = Join-Path $dest "security-$n"; $md = Join-Path $old 'SKILL.md'
    if ((Test-Path $md) -and (Select-String -Path $md -Pattern 'security-audit' -Quiet)) { Remove-Item -Recurse -Force $old; Write-Host "removed old security-$n" }
}
$target = Join-Path $dest 'security-audit'
if (Test-Path $target) { Remove-Item -Recurse -Force $target }
Copy-Item -Recurse $src $target
$evals = Join-Path $target 'evals'   # test project with fake keys: for developing the skill only
if (Test-Path $evals) { Remove-Item -Recurse -Force $evals }
Write-Host "installed security-audit -> $target"
Write-Host "In Claude Code: /security-audit   (or /security-audit full  to audit and fix in one go)"
