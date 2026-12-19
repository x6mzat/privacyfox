param(
  [string]$Profile = "1vpn"
)

$ErrorActionPreference = "Stop"
Write-Host "privacyFox Windows dev status"
Write-Host "Platform target: Windows 11 x64 only"
Write-Host "Current Windows mode: app-scoped WFP enforcer MVP (not Linux netns equivalent)."
Write-Host ""

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$enforcer = Join-Path $root "windows\service-cs\PrivacyFoxWfpEnforcer.exe"
$pol = Join-Path $env:ProgramFiles "Mozilla Firefox\distribution\policies.json"
$hosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"

Write-Host "Repo root: $root"
Write-Host "Enforcer exists: $(Test-Path $enforcer) ($enforcer)"
Write-Host "Firefox policies exists: $(Test-Path $pol) ($pol)"
Write-Host "Hosts file: $hosts"
try {
  $hostsText = Get-Content $hosts -Raw -ErrorAction Stop
  Write-Host "Hosts contains privacyfox block: $($hostsText.Contains('# BEGIN privacyfox-wfp'))"
} catch {
  Write-Host "Hosts read failed: $($_.Exception.Message)"
}

Write-Host ""
Write-Host "WFP/privacyfox session enumeration requires admin and may be verbose; use only in a VM when debugging."
Write-Host "Suggested checks (Admin PowerShell):"
Write-Host "  netsh wfp show filters file=$env:TEMP\privacyfox-wfp-filters.xml"
Write-Host "  Select-String -Path $env:TEMP\privacyfox-wfp-filters.xml -Pattern 'privacyfox'"
Write-Host "  python -m privacyfox doctor"
Write-Host "  python -m privacyfox start $Profile"
