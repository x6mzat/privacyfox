# PrivacyFox Windows 11 (Native MVP)

This directory contains the Windows 11 native enforcement prototype.

## Status (honest)

- **Platform target:** Windows 11 x64 only.
- **Current model:** app-scoped Windows Filtering Platform (WFP) enforcement for a selected `firefox.exe` (Windows-native best available equivalent in this codebase).
- **Not equivalent to Linux:** Linux uses a dedicated network namespace + nftables + veth + ephemeral mount sandbox. Windows currently does **not** have netns-equivalent isolation.
- **Protection claim:** no "protected/verified" claim. There is no exit-IP leak verification yet. The app reports/behaves fail-closed for session liveness (enforcer crash => Firefox terminated), but WFP policy itself is dynamic-session based.

## Components

- `windows/service-cs/PrivacyFoxWfpEnforcer.cs` - C#/.NET Framework WFP enforcer executable.
  - Opens a dynamic WFP session.
  - Adds provider/sublayer (`privacyfox`).
  - Adds ALE_AUTH_CONNECT_V4/V6 filters matched to the target app AppID.
  - Permits loopback (`127.0.0.1`, `::1`) for Firefox IPC.
  - Permits only pinned endpoint `IPv4:port` entries from the selected profile.
  - Default-blocks other IPv4/IPv6 connects for that app (DNS blocked because no DNS endpoint is allowlisted).
  - Temporarily injects pinned host mappings into Windows hosts file (removed on cleanup; stale block cleanup attempted on next run).
  - Temporarily installs session `policies.json` into Firefox distribution dir (backup/marker recovery attempted).

- `src/privacyfox/platforms/windows/wfp_session.py` - Python CLI/session runner for Windows WFP mode.
- `src/privacyfox/platforms/windows/firefox_process.py` - Firefox process launch/wait/terminate helpers.
- `src/privacyfox/gui/bridge.py` - GUI bridge; on Windows it launches the elevated enforcer and Firefox profile.
- `windows/service/` - Rust scaffold only (named-pipe protocol/status). **No WFP enforcement implemented.**

## Security properties (current)

What the current MVP does when running correctly:
- Applies app-scoped default-block WFP connect filters for the selected Firefox executable.
- Allows only pinned profile endpoint IP:port values (IPv4).
- Blocks DNS port 53 for that app by omission (no allow rule).
- Blocks IPv6 connect for that app by default.
- Uses a dedicated Firefox profile and privacyFox prefs/policies/extensions.
- Fail-closed session monitor: if the enforcer exits unexpectedly, the Python GUI/CLI terminates Firefox profile processes before continuing.

What it does NOT guarantee:
- No network-namespace isolation.
- No protection for non-Firefox apps.
- No guarantee against all DNS/DoH/DoT leak paths outside the app-scoped connect rules; manual testing required.
- No exit-IP verification/tunnel proof.
- No service-managed persistent enforcement.
- No atomic recovery if the GUI/monitor itself crashes at the wrong moment (dynamic WFP session removal is fail-open at BFE layer; monitor is compensating control).
- No full child-process/AppContainer/Job Object hardening yet.
- Hosts/policies mutations are system-wide temporary side effects.

## Requirements

- Windows 11 x64 (target).
- Administrator/UAC elevation for WFP enforcer.
- Mozilla Firefox installed.
- Python 3.11+ and project deps for source/dev run.
- .NET Framework `csc.exe` to build enforcer (or use prebuilt release EXE).

## Build enforcer

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:exe /out:windows\service-cs\PrivacyFoxWfpEnforcer.exe windows\service-cs\PrivacyFoxWfpEnforcer.cs
```

Or use:

```powershell
python windows/scripts/build_release_exes.py
```

## Run (development)

Run from an elevated PowerShell for the CLI enforcer path:

```powershell
.\.venv\Scripts\python -m privacyfox doctor
.\.venv\Scripts\python -m privacyfox list
.\.venv\Scripts\python -m privacyfox start 1vpn
```

GUI (non-elevated) will request UAC when starting the enforcer:

```powershell
.\.venv\Scripts\python -m privacyfox gui
```

## Manual validation checklist (Windows 11 VM)

Run in an isolated Windows 11 VM with snapshots. Do not run destructive firewall experiments on a host you rely on.

1. Start session and confirm enforcer logs `READY`.
2. Verify Firefox can reach only intended pinned endpoint behavior (profile-dependent).
3. Verify DNS is not directly reachable for Firefox (app-scoped): `nslookup` from outside Firefox should be unaffected; Firefox DNS/DoH behavior must be tested in-browser.
4. Verify IPv6 blocked for Firefox app.
5. Kill `PrivacyFoxWfpEnforcer.exe` while Firefox is running: Firefox should be terminated by privacyFox monitor (fail-closed session).
6. Kill GUI/CLI abruptly: confirm dynamic WFP filters are removed by BFE and inspect residual hosts/policies markers; rerun to confirm stale cleanup.
7. Confirm hosts file and Firefox `distribution/policies.json` restored after normal stop.
8. Confirm no Linux code paths/regressions (`pytest` on Linux CI).

## Known gaps / next engineering steps

- Move enforcement to a Windows service (SCM) with authenticated named-pipe IPC and strict ACLs.
- Replace dynamic-only session model with explicit lifecycle + recovery/persistence strategy (service-owned, reboot/crash resilient).
- Add exit-IP/tunnel verification channel for Windows (only then can UI claim "Protected").
- Extend process tracking beyond launcher PID to all Firefox profile processes (Job Object assignment by discovered PIDs / service-side tracking).
- Add AppContainer/LowBox evaluation (compatibility risk with Firefox).
- Add Windows-specific integration tests (admin VM) and CI smoke checks.
- Add signed binaries/update strategy and installer hardening.
