# Changelog

All notable changes to this project should be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once releases are tagged.

## [0.1.3] - 2026-05-08

### Added
- Windows 11 native WFP session hardening: fail-closed partial-start cleanup, session lock handling, status-file checks, and best-effort Job Object process termination for Firefox sessions.
- Windows WFP enforcer hardening: Administrator check, single-instance mutex, atomic status file writes, and transactional WFP filter installation/commit.
- Windows GUI/CLI fail-closed behavior when the WFP enforcer exits unexpectedly while Firefox is running (Firefox is terminated to avoid unprotected browsing).

### Changed
- README updated to reflect current Linux (primary netns) and Windows 11 (experimental app-scoped WFP) status, including limitations and run/build notes.
- Windows documentation updated to describe the actual enforcement model and remaining gaps (no netns equivalent, no exit-IP/tunnel verification, dynamic WFP session lifecycle).

### Fixed
- GitHub Actions CI workflow now uses valid action majors (ctions/checkout@v4, ctions/setup-python@v5).
- Ruff/lint regressions in Windows WFP Python modules fixed.

### Security
- Windows WFP status reporting no longer overwrites an error state with a cleaned state on failure.

## [0.1.2] - 2026-12-18

### Added
- Windows 11 WFP MVP: app-scoped default-block for Firefox with pinned `ip:port` allowlist, temporary pinned-hosts block and temporary Firefox policies, elevated via a small C# enforcer while the GUI stays unprivileged.
- Branded Windows release binaries: `privacyfox-gui.exe` (PyInstaller one-file, PyQt6) and `PrivacyFoxWfpEnforcer.exe` (C# WFP enforcer), both carrying the repository logo as icon.
- Enforcer lookup now works from source checkouts, frozen bundles and `PRIVACYFOX_WFP_ENFORCER` override.

### Fixed
- CI checks on Python 3.11/3.12: Ruff/Mypy clean, GUI smoke test skips when system GL libraries are missing.

## [0.1.0] - Unreleased

Suggested initial tagged release. Before tagging `v0.1.0`, verify:

- Signed verifier XPI and `.sha256` sidecar are published/installed as documented.
- All privileged integration checks pass on a supported kernel.
- Leak-testing table in `docs/leak-testing.md` is completed for supported profiles.
- Packaging metadata and repository URLs are final.

### Added
- Firefox launcher with dedicated network namespace and default-drop nftables kill switch.
- Host-side guard rules, IPv6 disable/drop, DNS pinning, and fail-closed verification model.
- Ephemeral tmpfs profile with hardened Firefox preferences and enterprise policies.
- Pinned XPI/add-on ID verification for extension profiles.
- Bubblewrap filesystem sandbox with fail-closed default.
- PyQt6 GUI, CLI, doctor checks, and unit/integration test suite.
