# Windows WFP Enforcer (experimental)

`PrivacyFoxWfpEnforcer.exe` applies **app-scoped** Windows Filtering Platform (WFP) filters for a target executable (Firefox).

## What it does
- Dynamic WFP session (filters removed when process exits / engine closes)
- Provider + sublayer (`privacyfox`) installed atomically in a WFP transaction
- Default **block** for target app on `ALE_AUTH_CONNECT_V4` and `ALE_AUTH_CONNECT_V6`
- Explicit **permit** rules for loopback (Firefox multiprocess IPC)
- Explicit **permit** rules for pinned `ip:port` allowlist entries (IPv4)
- DNS is blocked by default because no DNS endpoint is allowlisted
- Admin check + single-instance mutex (`Local\PrivacyFox.WfpEnforcer`) to avoid overlapping/conflicting enforcers
- Writes a status file (`--status`) for session diagnostics (`starting/ready/error/stopping/cleaned`)

## Important limitations (not final security model)
- Requires Administrator.
- App-scoped by executable AppID/path; not a full Windows network namespace.
- Dynamic WFP session means BFE removes filters when the enforcer/session ends. Python CLI/GUI compensates by terminating Firefox profile processes (fail-closed session behavior), but this is not a service-managed crash-resilient enforcement plane.
- No installer/service/ACL-hardened IPC yet.
- No verified "protected"/exit-IP claim until tunnel/exit verification + Windows VM tests pass.

## Build
```powershell
$env:PATH; # Windows .NET Framework csc.exe is enough
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:exe /out:windows\service-cs\PrivacyFoxWfpEnforcer.exe windows\service-cs\PrivacyFoxWfpEnforcer.cs
```

## Manual run (Admin PowerShell)
```powershell
cd C:\Users\994\Desktop\projects\privacyfox
.\windows\service-cs\PrivacyFoxWfpEnforcer.exe --app "C:\Program Files\Mozilla Firefox\firefox.exe" --allow "1.1.1.1:443"
```
Stop with Ctrl+C to remove filters.
