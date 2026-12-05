"""Loading and validation of extension profiles.

A profile is a YAML file.  It is the only place where extension-specific
knowledge lives, which keeps the privileged code generic and auditable.

Example
-------

.. code-block:: yaml

   slug: example
   name: Example VPN
   addon_id: example@example.invalid
   description: A no-account extension used as a template.
   homepage: https://example.invalid/
   xpi: example.xpi
   xpi_sha256: 0000...0000
   requires_account: false
   auto_start: true
   endpoints:
     - host: api.example.invalid
       ips: [203.0.113.10]
       ports: [443]
   preferences:
     network.proxy.type: 0
   managed_storage:
     autoConnect: true

Profiles that require an account are rejected: privacyFox deliberately does
not store credentials.  A profile without a pinned XPI digest is also
rejected, because the enterprise policy installs the XPI from a ``file://``
URL on every launch and the helper verifies the digest first.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from privacyfox.constants import (
    BUNDLED_PROFILE_DIR,
    DEFAULT_PROXY_PORTS,
    RUNTIME_DIR,
    SYSTEM_CONFIG_DIR,
    SYSTEM_HELPER_PATH,
    SYSTEM_VERIFIER_HOST,
    SYSTEM_VERIFIER_XPI,
)
from privacyfox.errors import ConfigError, ProfileNotFoundError
from privacyfox.models import Endpoint, ExtensionProfile
from privacyfox.util import (
    find_firefox,
    is_valid_hostname,
    is_valid_slug,
    parse_ipv4,
)

_LOG = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PREFERENCE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)+$")

SandboxMode = Literal["bwrap", "none"]
_SANDBOX_MODES = ("bwrap", "none")


@dataclass(frozen=True, slots=True)
class Settings:
    """Resolved runtime locations.

    Nothing here is persisted.  The values come from the environment or from
    the package defaults and are recomputed on every start.
    """

    profile_dirs: tuple[Path, ...]
    helper_path: Path
    firefox_path: Path | None
    runtime_dir: Path
    verifier_xpi: Path
    native_host_path: Path
    require_verification: bool = True
    sandbox: SandboxMode = "bwrap"

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if environ is None else environ
        profile_dirs: list[Path] = []
        override = env.get("PRIVACYFOX_PROFILE_DIR", "")
        for raw in override.split(os.pathsep):
            if raw.strip():
                profile_dirs.append(Path(raw).expanduser())
        profile_dirs.extend(_default_profile_dirs())
        profile_dirs = _dedupe(profile_dirs)

        firefox = env.get("PRIVACYFOX_FIREFOX")
        firefox_path = Path(firefox).expanduser() if firefox else find_firefox()

        require = env.get("PRIVACYFOX_REQUIRE_VERIFICATION", "1").strip().lower()
        sandbox_raw = env.get("PRIVACYFOX_SANDBOX", "bwrap").strip().lower()
        if sandbox_raw not in _SANDBOX_MODES:
            raise ConfigError(
                "PRIVACYFOX_SANDBOX must be 'bwrap' or 'none', not "
                f"{sandbox_raw!r}"
            )
        sandbox: SandboxMode = "bwrap" if sandbox_raw == "bwrap" else "none"
        if sys.platform == "win32":
            local = Path(env.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
            program_data = Path(env.get("ProgramData", r"C:\ProgramData"))
            default_runtime = local / "privacyfox" / "runtime"
            default_helper = local / "privacyfox" / "bin" / "privacyfox-service-client.exe"
            default_verifier = program_data / "privacyfox" / "xpi" / "verifier.xpi"
            default_native_host = program_data / "privacyfox" / "native-host" / "privacyfox-verifier-host.exe"
        else:
            default_runtime = RUNTIME_DIR
            default_helper = SYSTEM_HELPER_PATH
            default_verifier = SYSTEM_VERIFIER_XPI
            default_native_host = SYSTEM_VERIFIER_HOST
        return cls(
            profile_dirs=tuple(profile_dirs),
            helper_path=Path(env.get("PRIVACYFOX_HELPER", str(default_helper))).expanduser(),
            firefox_path=firefox_path,
            runtime_dir=Path(env.get("PRIVACYFOX_RUNTIME_DIR", str(default_runtime))).expanduser(),
            verifier_xpi=Path(
                env.get("PRIVACYFOX_VERIFIER_XPI", str(default_verifier))
            ).expanduser(),
            native_host_path=Path(
                env.get("PRIVACYFOX_NATIVE_HOST", str(default_native_host))
            ).expanduser(),
            require_verification=require not in {"0", "false", "no", "off"},
            sandbox=sandbox,
        )


def _default_profile_dirs() -> list[Path]:
    package_data = Path(__file__).resolve().parent / "data" / "extensions"
    if sys.platform == "win32":
        local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        return [
            package_data,
            local / "privacyfox" / "extensions",
            program_data / "privacyfox" / "extensions",
        ]
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
    return [
        package_data,
        config_home / "privacyfox" / "extensions",
        SYSTEM_CONFIG_DIR / "extensions",
        BUNDLED_PROFILE_DIR,
    ]


def _dedupe(paths: Iterable[Path]) -> list[Path]:
    seen: dict[str, None] = {}
    for path in paths:
        seen.setdefault(str(path), None)
    return [Path(item) for item in seen]


class ProfileCatalog:
    """A validated, read-only collection of profiles keyed by slug."""

    def __init__(self, profiles: Mapping[str, ExtensionProfile]) -> None:
        self._profiles = dict(profiles)

    @classmethod
    def load(cls, directories: Iterable[Path]) -> ProfileCatalog:
        profiles: dict[str, ExtensionProfile] = {}
        for directory in directories:
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob("*.yaml")):
                if path.name.startswith("."):
                    continue
                try:
                    profile = load_profile(path)
                except ConfigError as exc:
                    _LOG.warning("ignoring profile %s: %s", path, exc)
                    continue
                if profile.slug in profiles:
                    _LOG.warning(
                        "profile %s from %s overrides %s",
                        profile.slug,
                        path,
                        profiles[profile.slug].source,
                    )
                profiles[profile.slug] = profile
        return cls(profiles)

    def get(self, slug: str) -> ExtensionProfile:
        try:
            return self._profiles[slug]
        except KeyError as exc:
            raise ProfileNotFoundError(f"unknown profile: {slug}") from exc

    def all(self) -> tuple[ExtensionProfile, ...]:
        return tuple(sorted(self._profiles.values(), key=lambda item: item.name.lower()))

    def slugs(self) -> tuple[str, ...]:
        return tuple(profile.slug for profile in self.all())

    def __contains__(self, slug: object) -> bool:
        return slug in self._profiles

    def __len__(self) -> int:
        return len(self._profiles)


def load_profile(path: Path) -> ExtensionProfile:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")

    slug = _require_str(data, "slug", path)
    if not is_valid_slug(slug):
        raise ConfigError(f"{path}: invalid slug {slug!r} (use lowercase letters, digits, '-')")

    name = _require_str(data, "name", path)
    addon_id = _require_str(data, "addon_id", path)
    description = _optional_str(data, "description", path, default="")
    homepage = _optional_str(data, "homepage", path, default="")
    notes = _optional_str(data, "notes", path, default="")

    requires_account = _optional_bool(data, "requires_account", path, default=False)
    if requires_account:
        raise ConfigError(
            f"{path}: profile {slug!r} requires an account; privacyFox does not store "
            "credentials and only supports no-account auto-connect extensions"
        )

    auto_start = _optional_bool(data, "auto_start", path, default=True)
    if not auto_start:
        raise ConfigError(
            f"{path}: profile {slug!r} must auto-start; the sandbox has no way to "
            "click a connect button and the kill switch is already closed"
        )

    xpi_raw = data.get("xpi")
    if not isinstance(xpi_raw, str) or not xpi_raw.strip():
        raise ConfigError(f"{path}: 'xpi' must be a path to a pinned extension archive")
    xpi = _resolve_xpi(xpi_raw.strip(), path)

    sha_raw = data.get("xpi_sha256")
    if not isinstance(sha_raw, str) or not _SHA256_RE.match(sha_raw.lower()):
        raise ConfigError(f"{path}: 'xpi_sha256' must be a 64-character hex digest")
    xpi_sha256 = sha_raw.lower()

    endpoints = _parse_endpoints(data.get("endpoints"), path)
    preferences = _parse_preferences(data.get("preferences"), path)
    managed_storage = _parse_managed_storage(data.get("managed_storage"), path)

    return ExtensionProfile(
        slug=slug,
        name=name,
        addon_id=addon_id,
        description=description,
        homepage=homepage,
        xpi=xpi,
        xpi_sha256=xpi_sha256,
        requires_account=False,
        auto_start=True,
        endpoints=endpoints,
        preferences=preferences,
        managed_storage=managed_storage,
        notes=notes,
        source=path,
    )


def _require_str(data: Mapping[str, Any], key: str, path: Path) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{path}: '{key}' must be a non-empty string")
    return value.strip()


def _optional_str(
    data: Mapping[str, Any], key: str, path: Path, *, default: str
) -> str:
    value = data.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ConfigError(f"{path}: '{key}' must be a string")
    return value.strip()


def _optional_bool(
    data: Mapping[str, Any], key: str, path: Path, *, default: bool
) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError(f"{path}: '{key}' must be a boolean")
    return value


def _resolve_xpi(raw: str, profile_path: Path) -> Path:
    candidate = raw
    if candidate.startswith("file://"):
        candidate = candidate[len("file://") :]
    path = Path(candidate).expanduser()
    if not path.is_absolute():
        path = (profile_path.parent / path).resolve()
    return path


def _parse_endpoints(raw: Any, path: Path) -> tuple[Endpoint, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError(f"{path}: 'endpoints' must be a non-empty list")

    endpoints: list[Endpoint] = []
    for index, item in enumerate(raw):
        where = f"{path}: endpoints[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be a mapping")
        host = item.get("host")
        if not isinstance(host, str) or not host.strip():
            raise ConfigError(f"{where}.host must be a non-empty string")
        host = host.strip()

        ips_raw = item.get("ips", [])
        if ips_raw is None:
            ips_raw = []
        if not isinstance(ips_raw, list):
            raise ConfigError(f"{where}.ips must be a list")
        ips: list[str] = []
        for ip_raw in ips_raw:
            if not isinstance(ip_raw, str):
                raise ConfigError(f"{where}.ips must contain strings")
            try:
                ips.append(parse_ipv4(ip_raw))
            except ValueError as exc:
                raise ConfigError(f"{where}: {exc}") from exc

        literal: str | None
        try:
            literal = parse_ipv4(host)
        except ValueError:
            literal = None
        if literal is not None:
            # A bare IPv4 address is a valid endpoint, but it needs no hosts
            # entry.  Anything else that is not a hostname is a typo or an
            # IPv6 literal, which is rejected because IPv6 is disabled.
            if ips and ips != [literal]:
                raise ConfigError(f"{where}: IP literal host conflicts with ips list")
            ips = [literal]
        elif not is_valid_hostname(host):
            raise ConfigError(f"{where}.host is not a hostname or IPv4")

        ports_raw = item.get("ports", [])
        if ports_raw is None:
            ports_raw = []
        if not isinstance(ports_raw, list):
            raise ConfigError(f"{where}.ports must be a list")
        ports: list[int] = []
        for port in ports_raw:
            if isinstance(port, bool) or not isinstance(port, int):
                raise ConfigError(f"{where}.ports must contain integers")
            if not 1 <= port <= 65535:
                raise ConfigError(f"{where}.ports contains out-of-range port {port}")
            ports.append(port)

        endpoints.append(
            Endpoint(host=host, ips=tuple(dict.fromkeys(ips)), ports=tuple(dict.fromkeys(ports)))
        )
    return tuple(endpoints)


def _parse_preferences(raw: Any, path: Path) -> Mapping[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: 'preferences' must be a mapping")
    result: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not _PREFERENCE_RE.match(key):
            raise ConfigError(f"{path}: invalid preference name {key!r}")
        if isinstance(value, (dict, list)):
            raise ConfigError(f"{path}: preference {key!r} must be a scalar")
        result[key] = value
    return result


def _parse_managed_storage(raw: Any, path: Path) -> Mapping[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: 'managed_storage' must be a mapping or null")
    result: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key:
            raise ConfigError(f"{path}: managed storage keys must be non-empty strings")
        result[key] = value
    return result


def default_ports(profile: ExtensionProfile) -> tuple[int, ...]:
    """Ports to allow when a profile does not narrow them."""

    return profile.ports() or DEFAULT_PROXY_PORTS


Resolver = Callable[[str], Iterable[str]]


def pinned_ip_allowlist(profile: ExtensionProfile) -> frozenset[str]:
    """Return the IPv4 addresses that are pinned in the profile YAML.

    Unpinned hostnames cannot expand this set.  The sandbox allowlist is
    therefore defined by reviewed configuration, not by whatever the host
    resolver happens to return at start-up.
    """

    pinned: set[str] = set()
    for endpoint in profile.endpoints:
        for ip in endpoint.ips:
            pinned.add(parse_ipv4(ip))
        if _is_ipv4_literal(endpoint.host):
            pinned.add(parse_ipv4(endpoint.host))
    return frozenset(pinned)


def resolve_profile(profile: ExtensionProfile, resolver: Resolver) -> ExtensionProfile:
    """Return a copy of ``profile`` with hostnames resolved on the host.

    Resolution happens before the namespace is locked down.  Existing pinned
    IPs are used as-is.  For an endpoint without pinned IPs, resolver answers
    are accepted only when they are already in the profile-wide allowlist of
    pinned IPs.  This keeps CDN rotation from silently widening the firewall
    rules.  An unpinned, stale or empty answer is a hard error.
    """

    allowlist = pinned_ip_allowlist(profile)
    resolved: list[Endpoint] = []
    for endpoint in profile.endpoints:
        if endpoint.ips:
            resolved.append(endpoint)
            continue
        if _is_ipv4_literal(endpoint.host):
            resolved.append(endpoint.with_ips((endpoint.host,)))
            continue
        if not allowlist:
            raise ConfigError(
                f"profile {profile.slug!r} has no pinned IPv4 endpoints; refusing to "
                f"build an allowlist from DNS for {endpoint.host!r}"
            )
        try:
            answers = [parse_ipv4(item) for item in resolver(endpoint.host)]
        except Exception as exc:
            raise ConfigError(
                f"cannot resolve {endpoint.host!r} for profile {profile.slug!r}: {exc}"
            ) from exc
        unique = tuple(dict.fromkeys(answers))
        if not unique:
            raise ConfigError(
                f"host-side resolution returned no IPv4 address for {endpoint.host!r}"
            )
        unpinned = tuple(ip for ip in unique if ip not in allowlist)
        if unpinned:
            raise ConfigError(
                f"host-side resolution for {endpoint.host!r} returned unpinned "
                f"address(es) {', '.join(unpinned)}; update the profile allowlist "
                "deliberately after reviewing CDN rotation"
            )
        resolved.append(endpoint.with_ips(unique))
    return ExtensionProfile(
        slug=profile.slug,
        name=profile.name,
        addon_id=profile.addon_id,
        description=profile.description,
        homepage=profile.homepage,
        xpi=profile.xpi,
        xpi_sha256=profile.xpi_sha256,
        requires_account=profile.requires_account,
        auto_start=profile.auto_start,
        endpoints=tuple(resolved),
        preferences=profile.preferences,
        managed_storage=profile.managed_storage,
        notes=profile.notes,
        source=profile.source,
    )


def _is_ipv4_literal(value: str) -> bool:
    try:
        parse_ipv4(value)
    except ValueError:
        return False
    return True
