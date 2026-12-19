# privacyFox

[![CI](https://github.com/x6mzat/privacyfox/actions/workflows/ci.yml/badge.svg)](https://github.com/x6mzat/privacyfox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Releases](https://img.shields.io/github/v/release/x6mzat/privacyfox?include_prereleases&display_name=tag&sort=semver)](https://github.com/x6mzat/privacyfox/releases)

privacyFox is a **privacy-focused Firefox launcher** with a **fail-closed** network model.

- **Linux (primary, strongest isolation):** runs Firefox inside a dedicated network namespace (`netns`) with default-drop `nftables` rules, DNS/IPv6 leak controls, and ephemeral profile handling.
- **Windows 11 (experimental, native):** app-scoped Windows Filtering Platform (WFP) enforcement for `firefox.exe` (default-block + pinned endpoint allowlist). This is **not** Linux netns-equivalent and currently has **no exit-IP/tunnel verification**.

> **Important:** privacyFox is **not a system VPN**. It only constrains the launched Firefox session (Linux netns or Windows app-scoped WFP). Other apps are not protected.

> **1VPN free-proxy warning:** the bundled 1VPN profile uses free "HTTPS proxy" endpoints that terminate TLS with provider-controlled certificates. While 1VPN is connected, some HTTPS sites may fail with certificate errors (for example `SSL_ERROR_BAD_CERT_DOMAIN`). HSTS sites do not allow exceptions: **do not add one**; that would accept a man-in-the-middle. This profile is for leak testing, not real browsing. Use a system VPN (WireGuard/OpenVPN) or a local SOCKS proxy for real browsing.

---

## Why privacyFox?

Most "browser VPN" setups fail in messy ways: DNS leaks, IPv6 leaks, proxy bypasses, persistent browser state, or silent tunnel failures. privacyFox treats those as engineering problems:

- **Fail closed**: if the tunnel is not verified, the session is not trusted.
- **Ephemeral by default**: profile lives in tmpfs and is torn down after use.
- **Inspectable**: plain Python, nftables rules, YAML profiles, tests, docs.
- **Honest**: clear threat model and limitations - no magic anonymity claims.

---

## Features

### Network & Kill Switch
- **Dedicated network namespace** per session (`pf-<id>`).
- **Default-drop nftables egress**: only pinned VPN/proxy endpoints/ports allowed.
- **Host-side guard rules** on the veth pair as a second layer.
- **DNS leak protection**: no resolver in namespace; hostnames resolved before lockdown and pinned in `/etc/hosts`; port 53 blocked.
- **Resolver allowlist**: DNS answers are accepted only if they are already pinned in the reviewed profile; stale or rotated IPs fail closed.
- **IPv6 leak protection**: IPv6 disabled in namespace and dropped by firewall rules.
- **Fail-closed verification**: session becomes protected only after exit IP differs from real IP.

### Browser Privacy & Fingerprinting
- **Ephemeral tmpfs profile** (noswap) - no persistent history/cache/session restore on disk.
- **Hardened Firefox preferences/policies**: telemetry, safe browsing remote features, disk cache, history, and other leaky defaults disabled where appropriate.
- **Fingerprint persona selector** in GUI:
  - `Random (Firefox)` (coherent, recommended)
  - Firefox: Linux / Windows / macOS
  - Chrome: Linux / Windows / macOS
  - Edge: Windows
  - Safari: macOS
  - Zen: Linux / Windows
- **New fingerprint button**: restarts session with a fresh ephemeral identity (and new random Firefox persona when Random is selected).
- **Anti-fingerprinting hardening**: Fingerprinting Protection (FPP), WebGL disabled, WebAudio disabled, referer trimming, device sensors disabled, etc.
- **Explicit WebRTC lockdown**: peer connections, media devices, mDNS/IP obfuscation, TURN/ICE servers and document-supplied ICE servers are disabled and policy-locked.
- **Coherent personas**: each persona carries UA, platform, timezone, Accept-Language, locale, window-size and font preferences together.
- **Honest caveat**: spoofing a non-Firefox browser UA from Firefox can create engine-level mismatches detectable by advanced fingerprinting. Personas do **not** change the host OS timezone, physical screen, GPU or installed fonts.

### GUI & UX
- **PyQt6 desktop GUI** (no Electron/web UI).
- Profile selector, Start/Stop, Leak test, status pill.
- **Origin IP / Exit IP** display (Origin IP hidden by default with eye toggle).
- **New fingerprint** button in helper.
- Diagnostics/log view (in-memory, no disk logging by default).
- In-session privacyFox homepage with exit IP check, fingerprint snapshot, burner mail/SMS links, and OPSEC resources.

### Extensions & Profiles
- **Extension-based VPN profiles** via YAML.
- Bundled/pinned profile support (e.g., 1VPN profile included in repo data).
- **Pinned XPI digest + add-on ID checks** before install.
- Extensions requiring account or manual connect are rejected by schema (by design).
- Bundled privacy extensions: uBlock Origin, privacyFox inspector (internal).

### Security Model
- **Root only for privileged network/setup tasks** via `pkexec`/polkit helper.
- **Firefox runs inside a bubblewrap filesystem sandbox by default**: private `/tmp`, read-only system directories, no real `$HOME`, user/PID namespaces, dropped host capabilities and `no_new_privs`.
- **Only the display socket you need is passed through** (one X11 or Wayland socket), plus an Xauthority file bind-mounted at a sandbox path when required.
- **Firefox runs unprivileged** as the desktop user.
- **No credentials persisted** by privacyFox.
- **In-memory logging** by default; diagnostics can be copied manually.

---

## Quick Start (from source)

The secure default requires the signed verifier extension and native host, and
verification stays on. `privacyfox doctor` must show no `[FAIL]` failures before you
start a real session.

```bash
git clone https://github.com/x6mzat/privacyfox.git
cd privacyfox

python -m venv .venv
.venv/bin/pip install -e .

# Install helper/polkit/native host (asks for sudo once)
scripts/install-dev.sh

# Secure start also needs a signed verifier XPI plus its .sha256 sidecar under
# /usr/local/share/privacyfox/xpi/. If you build it yourself, signing needs
# AMO_JWT_ISSUER and AMO_JWT_SECRET:
#   scripts/build-verifier.sh --sign --install

# Run doctor: verification must be enabled and every check must pass
PRIVACYFOX_HELPER=/usr/local/lib/privacyfox/privacyfox-helper \
PRIVACYFOX_NATIVE_HOST=/usr/local/lib/privacyfox/privacyfox-verifier-host \
PRIVACYFOX_VERIFIER_XPI=/usr/local/share/privacyfox/xpi/verifier.xpi \
.venv/bin/privacyfox doctor
```

Start GUI with the secure default (do not set `PRIVACYFOX_REQUIRE_VERIFICATION=0`):

```bash
PRIVACYFOX_HELPER=/usr/local/lib/privacyfox/privacyfox-helper \
PRIVACYFOX_NATIVE_HOST=/usr/local/lib/privacyfox/privacyfox-verifier-host \
PRIVACYFOX_VERIFIER_XPI=/usr/local/share/privacyfox/xpi/verifier.xpi \
.venv/bin/privacyfox gui
```

### Development / lab only - not for sensitive browsing

> **Warning:** the commands below disable exit-address verification. The state
> can become `Protected` without proof that traffic is leaving through the
> tunnel. Use a disposable VM and non-sensitive sites only. Never use this for
> real accounts, messages or browsing.

```bash
# LAB ONLY: removes leak-test proof
export PRIVACYFOX_REQUIRE_VERIFICATION=0
.venv/bin/privacyfox gui
```

### Windows 11 (experimental, native WFP)

For source/dev runs, build the enforcer and run the app (GUI requests UAC for the enforcer when starting a Windows WFP session):

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:exe /out:windows\service-cs\PrivacyFoxWfpEnforcer.exe windows\service-cs\PrivacyFoxWfpEnforcer.cs
python -m privacyfox gui
```

CLI (from an elevated PowerShell):

```powershell
python -m privacyfox start <profile-slug>
```

Notes:
- App-scoped enforcement for the selected `firefox.exe` only.
- No Linux netns equivalent, no exit-IP verification, no "Protected/verified" claim.
- Session is fail-closed on enforcer exit (Firefox is terminated), but enforcement is still dynamic-session/WFP based.
- See [`windows/README.md`](windows/README.md) for the full status and validation checklist.

---

## Requirements

- **Linux** (Arch Linux target; other distros possible with equivalent deps)
- **Kernel/features**: network namespaces, nftables; Linux 6.5+ recommended for `tmpfs noswap`
- **Python** 3.11+
- **Firefox** 128+
- **System packages**: `iproute2`, `nftables`, `util-linux` (`setpriv`, `mount`), `bubblewrap` (`bwrap`), `polkit`
- **Python deps**: `PyQt6`, `PyYAML`

### Platform support

- **Linux / Arch Linux (primary):** development and packaging target. Packaging files live in `packaging/`.
- **Debian / Ubuntu / Fedora:** expected to work with equivalent packages, but currently **untested** by this repository's CI/manual release checklist. You may need to adjust package names, polkit paths, Firefox policy directories, and kernel/sysctl defaults. Run `privacyfox doctor` and treat failures as blockers.
- **Windows 11 x64 (experimental):** native WFP app-scoped enforcement prototype (`windows/`). Requires Administrator/UAC for the enforcer. No netns-equivalent isolation, no exit-IP/tunnel verification, and no service-managed persistent enforcement yet. See [`windows/README.md`](windows/README.md).

Check everything with:

```bash
privacyfox doctor
```

### Filesystem sandbox setting

bubblewrap is required by default. The privileged launch fails closed if
`bwrap` is missing or cannot start. For debugging only, you can disable the
filesystem sandbox explicitly:

```bash
PRIVACYFOX_SANDBOX=none privacyfox gui
```

> **Warning:** `PRIVACYFOX_SANDBOX=none` exposes the real home directory and
> writable host runtime directories to Firefox. Use it only in a disposable lab
> VM. The GUI and `privacyfox doctor` show a visible warning when it is set.

To run the real filesystem test (needs bubblewrap and namespace support):

```bash
PRIVACYFOX_BWRAP_INTEGRATION=1 .venv/bin/python -m pytest -m privileged tests/integration/test_bwrap_real.py -v
```

---

## Releases

Prebuilt releases are published on the [GitHub Releases page](https://github.com/x6mzat/privacyfox/releases). Always download assets from that page and verify the published SHA-256 digest before running them.

| Version | Date | Highlights | Assets |
| --- | --- | --- | --- |
| [v0.1.3](https://github.com/x6mzat/privacyfox/releases/tag/v0.1.3) | 2026-05-08 | Windows-native WFP hardening follow-up: fail-closed session cleanup, enforcer admin/mutex/status/transaction hardening, CI fix, and updated docs/README. Linux behaviour unchanged. | Windows source build (no prebuilt assets attached by this release) |
| [v0.1.2](https://github.com/x6mzat/privacyfox/releases/tag/v0.1.2) | 2026-12-18 | Windows 11 WFP release: branded GUI + app-scoped WFP enforcer, pinned hosts injection, temporary Firefox policies, session lifecycle fixes. Linux behaviour unchanged. | [`privacyfox-gui.exe`](https://github.com/x6mzat/privacyfox/releases/download/v0.1.2/privacyfox-gui.exe), [`PrivacyFoxWfpEnforcer.exe`](https://github.com/x6mzat/privacyfox/releases/download/v0.1.2/PrivacyFoxWfpEnforcer.exe) |
| [v0.1.1](https://github.com/x6mzat/privacyfox/releases/tag/v0.1.1) | 2026-11-26 | Initial fail-closed netns/nftables Firefox launcher with PyQt6 GUI, CLI, 1VPN profile, uBlock Origin, inspector, homepage/fingerprint UI and dev install flow. | Source tarball / zipball on the release page |

### v0.1.2 asset checksums

```
427017b0bf0db863e7e5e49792678ffdb829640b115a9094cc26afacf2fabf67  privacyfox-gui.exe
ebbde33f7512dfbb1a4f567d14f13ff2def93d3f30123606f854b94f2c5f9c97  PrivacyFoxWfpEnforcer.exe
```

> Note: the Windows WFP build is an app-scoped MVP and is **not** equivalent to Linux netns isolation. It blocks DNS/IPv6 for the Firefox app and allows only pinned profile endpoints. If the enforcer dies, the Python CLI/GUI terminates Firefox (fail-closed session behavior), but this is not a service-managed crash-resilient enforcement plane and there is no exit-IP/tunnel verification. For full isolation, use Linux.

### Installing from a release

- **Windows 11:** download `privacyfox-gui.exe` from the latest release, verify the SHA-256, run it, choose a profile, start a session and approve the UAC prompt for the bundled enforcer.
- **Linux:** no prebuilt Linux package is published yet; use the Arch packaging files under `packaging/` or the source install below.

---

## Installation

### A) Arch Linux / packaging (recommended for end users)

The repo includes packaging files under `packaging/` (PKGBUILD, desktop file, polkit policy, tmpfiles, helper wrapper). Build/install with your preferred Arch workflow (e.g. `makepkg -si` in a packaging context adapted to your setup).

The package is intended to install:
- helper and polkit action
- native messaging host
- desktop entry
- `/etc/firefox/policies` handling as needed
- runtime dirs like `/run/privacyfox`, `/run/netns`

### B) Development install (source checkout)

```bash
python -m venv .venv
.venv/bin/pip install -e .[dev]
scripts/install-dev.sh
```

`scripts/install-dev.sh` installs dev-friendly helper/native host integration so `pkexec` can launch the helper.

Optional shell env (add to `~/.bashrc` or env config):

```bash
export PRIVACYFOX_HELPER=/usr/local/lib/privacyfox/privacyfox-helper
export PRIVACYFOX_NATIVE_HOST=/usr/local/lib/privacyfox/privacyfox-verifier-host
export PRIVACYFOX_VERIFIER_XPI=/usr/local/share/privacyfox/xpi/verifier.xpi
export PRIVACYFOX_REQUIRE_VERIFICATION=0  # dev only
```

---

## Usage

### GUI

```bash
privacyfox gui
# or just
privacyfox
```

**Typical flow:**
1. Select a VPN/extension profile.
2. Select a **Fingerprint persona** (recommended: `Random (Firefox)`).
3. Click **Start protected session** (Polkit prompt for privileged helper).
4. Wait for status **Protected**.
5. Optionally click **Leak test**.
6. Click **New fingerprint** to restart with a fresh ephemeral identity.
7. Click **Stop** when done (namespace, firewall, veth, tmpfs profile are cleaned up).

**GUI fields:**
- **Origin IP**: your host/public IP observed by helper (hidden by default).
- **Exit IP**: browser exit IP observed through tunnel/session checks.
- **Profile**: active extension profile.
- **Uptime**: session duration.

### CLI

```bash
privacyfox doctor                 # check deps/kernel/features
privacyfox list                   # list available extension profiles
privacyfox start <profile-slug>   # foreground session; Ctrl+C stops it
privacyfox gui                    # launch GUI
```

Useful flags:
- `--no-pkexec` - start helper directly (development only; you must handle privileges)
- `--python-helper` - run helper as Python module (dev)
- `privacyfox start <slug> --timeout 60` - stop waiting after N seconds (0 = forever)

Example:

```bash
privacyfox list
privacyfox start 1vpn
```

---

## Fingerprint Personas (User-Friendly + Geek Notes)

privacyFox includes a **Fingerprint persona** selector in the GUI.

### User-friendly view
Pick how you want the browser to "look" to websites:
- **Random (Firefox)**: best balance. Picks a coherent Firefox Linux/Windows/macOS identity per session.
- **Specific persona**: choose a browser/OS combination.

Use **New fingerprint** to restart the session and get a fresh identity.

### Geek view (important)
A persona is one selected object, used for both `user.js` and Firefox's
environment. It sets `general.useragent.override`, `general.platform.override`,
`general.oscpu.override`, `general.appversion.override`,
`general.useragent.locale`, `intl.accept_languages`, `TZ`,
`privacy.window.maxInnerWidth`, `privacy.window.maxInnerHeight` and
`font.system.whitelist` from the same definition.

- **Firefox does not let RFP and UA override play nicely**: RFP ignores `general.useragent.override`. For persona spoofing, privacyFox disables RFP and uses **FPP + hardening** instead.
- Non-Firefox UAs (Chrome/Safari/Edge/Zen UA strings) on a Firefox engine can cause **engine-level mismatches** (JS APIs, objects, behavior). Advanced fingerprinting can detect this.
- **Best coherence:** use `Random (Firefox)` or a Firefox persona.
- **Timezone:** `TZ` is set for the browser process. The host OS timezone is unchanged, and no claim is made that every JS timezone API is overridden.
- **Accept-Language/locale:** `intl.accept_languages`, `general.useragent.locale`, `LANG`, `LC_ALL` and `LANGUAGE` come from the persona. This does not install a new system locale.
- **Screen size:** `privacy.window.maxInnerWidth/Height` cap the inner window to the persona's dimensions. Firefox still sees the real `screen.width`/`screen.height` from the display server; the window manager may not honour the cap exactly.
- **Fonts:** `font.system.whitelist` is narrowed to a small set chosen for the persona. The fonts are **not installed**; missing fonts on a Linux host remain detectable.
- **No claim of 100% undetectability.** Fingerprinting is multi-signal (network, behavior, GPU, timing, actual installed fonts, etc.).

---

## WebRTC and local-address leaks

WebRTC is disabled explicitly, not only through RFP. The locked preferences
include `media.peerconnection.enabled=false`,
`media.peerconnection.ice.no_host=true`,
`media.peerconnection.ice.default_address_only=true`,
`media.peerconnection.ice.relay_only=true`,
`media.peerconnection.ice.proxy_only=true`,
`media.peerconnection.ice.obfuscate_host_addresses=true`,
`media.peerconnection.turn.disable=true`,
`media.peerconnection.use_document_iceservers=false`,
`media.navigator.enabled=false` and the deprecated
`media.navigator.mozgetusermedia.enabled=false`.

These are best-effort Firefox preferences. Do **not** assume RFP is protecting
WebRTC in persona mode, because personas disable RFP. Verify with the manual
checks in [`docs/leak-testing.md`](docs/leak-testing.md) after any profile or Firefox
upgrade. If a leak test shows a local address, treat the session as failed.

---

## DNS pinning and stale IPs

Profile endpoints may carry pinned IPv4 addresses. Those addresses are used
directly and no resolver is consulted. If an endpoint has no pinned IPs, the
host resolver may be used **only** when every returned address is already in
the profile-wide allowlist of pinned IPs. There is no allowlist to inherit if a
profile pins nothing, so the session fails closed.

This is deliberate: CDN records rotate. A rotated IP is not automatically
trusted just because the system resolver returned it. Review the new address,
confirm it belongs to the VPN provider, update the YAML endpoint list, and then
start a new session. Expect temporary connection failures after a rotation;
that is safer than silently widening the firewall.

---

## X11 vs Wayland

The filesystem sandbox passes exactly one local display socket: `WAYLAND_DISPLAY`
when present, otherwise `DISPLAY`. No DBus session bus or SSH agent is passed.

- **Wayland (preferred):** clients are isolated from one another by the
  compositor. The compositor is still trusted.
- **X11:** any X client may be able to inspect other windows, clipboard content
  and input events. Browser sandboxing does not fix this. `privacyfox doctor`
  shows a warning on X11 and recommends Wayland.
- No display socket means no GUI session. Use a dedicated X server or a Wayland
  session rather than sharing a general-purpose X11 desktop.

---

## Extension Profiles

Profiles are YAML files describing a browser VPN extension and its allowed endpoints.

### Where profiles are loaded from
Profile discovery/resolution is handled by `ProfileCatalog`/`Settings` (see `src/privacyfox/config.py`). Typical locations include:
- package data (bundled templates/profiles)
- user config: `~/.config/privacyfox/extensions`
- system: `/etc/privacyfox/extensions`
- `/usr/share/privacyfox/extensions`
- extra dirs via `PRIVACYFOX_PROFILE_DIR` (colon-separated)

### Minimal schema example

```yaml
slug: my-vpn
name: My VPN
addon_id: my-vpn@example.invalid
description: A free, no-account, auto-connect extension.
homepage: https://example.invalid/
xpi: my-vpn.xpi
xpi_sha256: "<64 hex characters>"
requires_account: false
auto_start: true
endpoints:
  - host: api.example.invalid
    ips: [203.0.113.10]
    ports: [443]
  - host: proxy.example.invalid
    ips: [203.0.113.11, 203.0.113.12]
    ports: [443, 8080]
preferences:
  network.proxy.type: 1
managed_storage:
  autoConnect: true
```

### Key rules / validations
- `requires_account: true` is rejected (no credential persistence in ephemeral model).
- `auto_start: false` is rejected (kill switch is already closed; no manual clicking flow).
- IPv6 addresses are rejected.
- `xpi_sha256` and add-on ID are verified before install.
- Locked/hardening-sensitive preferences cannot be overridden in unsafe ways.

### Pinning an XPI

```bash
sha256sum my-vpn.xpi
```

Inspect metadata (example):

```bash
python - <<'PY'
from pathlib import Path
from privacyfox.extensions.loader import inspect_xpi, describe
print(describe(inspect_xpi(Path("my-vpn.xpi"))))
PY
```

When a vendor updates the XPI, the digest changes - **session should fail closed** until you review and re-pin. That's intentional.

See also: [`docs/extension-profiles.md`](docs/extension-profiles.md)

---

## How It Works (Architecture)

```text
Linux (primary)
  GUI/CLI (unprivileged)
      -> pkexec/polkit -> helper (root, 1 session)
            -> create netns + veth
            -> apply default-drop nftables + host guard
            -> prepare ephemeral profile/prefs/extensions
            -> launch Firefox (unprivileged) inside netns
            -> verify exit IP != real IP (fail closed)

Windows 11 (experimental)
  GUI/CLI
      -> elevated WFP enforcer (UAC/admin)
            -> app-scoped WFP default-block for firefox.exe
            -> allow only pinned endpoint IP:port + localhost IPC
            -> launch Firefox with isolated profile
            -> if enforcer exits: terminate Firefox (fail-closed session behavior)
```

### Session lifecycle (high level)
1. **Preflight/prepare**: resolve profile, validate XPI, prepare runtime paths.
2. **Network setup**: create netns/veth, apply nftables rules, configure DNS pinning.
3. **Profile setup**: mount tmpfs (noswap), write hardened prefs/policies, install extensions, set persona.
4. **Launch Firefox** as unprivileged user inside namespace.
5. **Verify**: compare host real IP vs browser exit IP.
6. **Protected** only on successful verification (or dev mode if explicitly disabled).
7. **Teardown**: stop Firefox, remove rules/ns/veth, unmount tmpfs, discard profile.

### Verification model
- Helper measures **real host public IP** (directly).
- Browser-side check obtains **exit IP** through tunnel.
- Session is accepted only if IPs are valid/public and different (fail closed on mismatch/error).
- Verification files/state are handled in session runtime (e.g. `verification.json`).

---

## Security Model (What privacyFox Tries To Guarantee)

| Area | Goal | Mechanism |
|---|---|---|
| Network egress | No silent bypass outside allowed endpoints | netns + nftables default-drop + host guard |
| DNS | No DNS leak to system resolver | pinned hosts, no resolver in netns, port 53 blocked |
| IPv6 | No IPv6 leak | IPv6 disabled/dropped |
| Browser state | No persistent disk traces | tmpfs profile, noswap, teardown cleanup |
| Extension integrity | No silent tampered update | pinned SHA-256, addon ID check, updates disabled |
| Privilege separation | Minimize root surface | root helper only for setup; Firefox unprivileged |
| Verification | No "protected" claim without proof | fail-closed real vs exit IP check |

See [`THREAT-MODEL.md`](THREAT-MODEL.md) for the full, conservative model.

---

## Threat Model (Summary)

### In scope / partially mitigated
- Local network observers (limited to seeing allowed endpoint traffic)
- DNS/IPv6 leaks from browser session
- Persistent local browser traces (disk)
- Some fingerprinting surfaces (via FPP/hardening/personas)
- Accidental proxy/tunnel failure (kill switch + verification)

### Out of scope / not solved
- **Malicious/compromised VPN extension** (trusted-but-pinned model)
- **VPN provider logging or malicious exit**
- **Local root / kernel compromise**
- **Full anonymity / perfect untraceability**
- **All fingerprinting vectors** (especially engine-level mismatches when spoofing other browser UAs)
- **Protecting other apps on the host** (not a system VPN)

---

## Configuration & Environment Variables

Common environment variables:

| Variable | Purpose | Example |
|---|---|---|
| `PRIVACYFOX_HELPER` | Path to privileged helper | `/usr/local/lib/privacyfox/privacyfox-helper` |
| `PRIVACYFOX_NATIVE_HOST` | Path to native messaging host | `/usr/local/lib/privacyfox/privacyfox-verifier-host` |
| `PRIVACYFOX_VERIFIER_XPI` | Path to verifier XPI | `/usr/local/share/privacyfox/xpi/verifier.xpi` |
| `PRIVACYFOX_REQUIRE_VERIFICATION` | Require leak verification (`1`/`0`) | `0` for dev only |
| `PRIVACYFOX_PROFILE_DIR` | Extra extension profile dirs (colon-separated) | `~/.config/privacyfox/extensions` |
| `PRIVACYFOX_LOGO` | Custom logo path for GUI/homepage | `/path/to/logo.svg` |

> Exact behavior/defaults are defined in `src/privacyfox/config.py` and related modules.

---

## Development

### Setup

```bash
python -m venv .venv
.venv/bin/pip install -e .[dev]
```

### Run checks

```bash
scripts/check.sh
```

`scripts/check.sh` runs the project checks (compile/pytest/ruff/mypy as configured in repo).

Or individually:

```bash
.venv/bin/pytest
.venv/bin/ruff check src tests
.venv/bin/mypy src/privacyfox
```

### Build/sign verifier (advanced)

```bash
scripts/build-verifier.sh
# signing requires AMO credentials:
# AMO_JWT_ISSUER / AMO_JWT_SECRET
scripts/build-verifier.sh --sign --install
```

### Dev install helper/polkit/native host

```bash
scripts/install-dev.sh
```

---

## Project Layout

```text
src/privacyfox/
  cli.py                 CLI entrypoint/commands
  config.py              settings + profile discovery
  core/
    session.py           session orchestration / status / verification flow
    netns.py             namespace, veth, NAT, teardown
    firewall.py          nftables rules generation
    dns.py               pinned hosts / DNS handling
    profile.py           ephemeral profile, prefs, persona spoofing
    policies.py          Firefox policies/preferences hardening
    verify.py            real vs exit IP verification
    doctor.py            preflight checks
  platforms/windows/     Windows WFP session + process/job-object helpers
  browsers/
    firefox.py           Firefox launch spec
    sandbox.py           privileged handoff / sandboxing helpers
  extensions/            XPI inspection + install logic
  helper/                privileged daemon + client protocol
  gui/                   PyQt6 GUI
  data/                  bundled profiles/extensions/homepage/assets

verifier/                companion extension + native host
docs/                    architecture, profiles, leak test docs
packaging/               PKGBUILD, desktop, polkit, tmpfiles
windows/                 Windows 11 WFP enforcer prototype + scripts/docs
scripts/                 dev/install/check/build scripts
tests/                   unit/integration tests
```

---

## Troubleshooting

### `privacyfox doctor` fails
- Install missing packages reported by doctor.
- Ensure nftables/iproute2/polkit are present and kernel supports namespaces.
- For tmpfs noswap issues, use a recent kernel (6.5+ recommended).

### GUI starts but session won't become Protected
- Check VPN profile endpoints and extension behavior.
- Confirm verifier setup (`PRIVACYFOX_VERIFIER_XPI`, native host, verification settings).
- In dev mode, set `PRIVACYFOX_REQUIRE_VERIFICATION=0` only to debug non-verification issues.
- Run `privacyfox doctor` and inspect GUI diagnostics.

### "New fingerprint" doesn't change what I expected
- It restarts the session and applies the selected persona.
- `Random (Firefox)` gives a coherent Firefox persona; it's not "random everything".
- RFP-style common fingerprints and persona spoofing have tradeoffs; no method is perfect.

### A site breaks
- Some privacy hardening breaks sites (WebGL/WebAudio/cookies/referrer behavior/fingerprinting defenses).
- Try a different fingerprint persona (Firefox personas are most coherent).
- Some breakage is an expected privacy tradeoff.

### iphey / browserscan shows inconsistencies
- Non-Firefox personas can be detected by engine mismatches.
- Use `Random (Firefox)` for best coherence.
- Some sites use multiple signals beyond UA/platform.

---

## Limitations (Read This)

- **Not a system VPN**. Only the launched Firefox session is targeted.
- **Extension trust**: VPN extension is pinned but not audited by privacyFox.
- **Provider trust**: exit IP verification proves tunnel usage, not provider no-logs claims.
- **Fingerprinting**: reduced, not eliminated. Spoofing can add mismatch signals.
- **Verification dependencies**: relies on reachable IP-echo endpoints/check flow.
- **Local root/compromised host** is out of scope.
- **Windows WFP mode is experimental**: app-scoped only (no netns equivalent), no exit-IP/tunnel verification, no service-managed crash-resilient enforcement. Fail-closed session handling terminates Firefox if the enforcer exits.

---

## Documentation

- [`THREAT-MODEL.md`](THREAT-MODEL.md) - security boundaries and invariants
- [`docs/architecture.md`](docs/architecture.md) - module map and session lifecycle
- [`windows/README.md`](windows/README.md) - Windows 11 WFP prototype status, limits, and validation checklist
- [`docs/extension-profiles.md`](docs/extension-profiles.md) - profile schema and step-by-step authoring
- [`docs/leak-testing.md`](docs/leak-testing.md) - reproducible manual leak tests
- [`docs/comparison.md`](docs/comparison.md) - honest comparison with related tools
- [`SECURITY.md`](SECURITY.md) - vulnerability reporting
- [`CHANGELOG.md`](CHANGELOG.md) - notable changes
- [Releases](https://github.com/x6mzat/privacyfox/releases) - published binaries, checksums and release notes

---

## Contributing / Dev Notes

- Keep changes fail-closed where security-sensitive.
- Prefer clear, testable modules over clever magic.
- Update docs when behavior changes (especially security/fingerprinting/verification).
- Run `scripts/check.sh` before pushing.

---

## Repository

https://github.com/x6mzat/privacyfox

## License

MIT - see [`LICENSE`](LICENSE).

