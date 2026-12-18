"""Fixed names, paths and network parameters.

Everything that an auditor may want to change lives here rather than being
scattered through the code.  The values are deliberately boring: a single
IPv4 /30 link between the host and the sandbox namespace, a small set of
prefixes for interfaces, and table names that are easy to spot in ``nft
list ruleset``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

APP_NAME: Final = "privacyFox"
APP_ID: Final = "io.github.privacyfox"
VERSION: Final = "0.1.2"
USER_AGENT: Final = f"{APP_NAME}/{VERSION}"

# ---------------------------------------------------------------------------
# Filesystem layout
# ---------------------------------------------------------------------------

SYSTEM_CONFIG_DIR: Final = Path("/etc/privacyfox")
SYSTEM_DATA_DIR: Final = Path("/usr/share/privacyfox")
SYSTEM_RUNTIME_DIR: Final = Path("/run/privacyfox")
SYSTEM_HELPER_PATH: Final = Path("/usr/lib/privacyfox/privacyfox-helper")
SYSTEM_VERIFIER_XPI: Final = SYSTEM_DATA_DIR / "xpi" / "verifier.xpi"
SYSTEM_NATIVE_HOST_MANIFEST: Final = SYSTEM_DATA_DIR / "native-host" / "io.github.privacyfox.verifier.json"

#: Extension profiles shipped with the package.
BUNDLED_PROFILE_DIR: Final = SYSTEM_DATA_DIR / "extensions"

#: Session scratch space.  ``/run`` is a tmpfs on Arch, but the session
#: module creates a private tmpfs on top of it anyway so that ``noswap`` can
#: be enforced and the browser never touches persistent storage.
RUNTIME_DIR: Final = SYSTEM_RUNTIME_DIR

#: tmpfs used for the whole session.  ``noexec`` is safe because Firefox is
#: executed from ``/usr``; ``noswap`` is the important one.
TMPFS_SIZE: Final = "1G"
TMPFS_OPTIONS: Final = "rw,nosuid,nodev,noexec,noswap"
VPN_XPI_FILENAME: Final = "vpn.xpi"
VERIFIER_XPI_FILENAME: Final = "verifier.xpi"

#: Firefox's own state directories are redirected here.  They only ever live
#: inside the private tmpfs.
SESSION_SUBDIRS: Final = (
    "home",
    "profile",
    "runtime",
    "cache",
    "tmp",
    "policies",
    "logs",
)

# ---------------------------------------------------------------------------
# Network layout
# ---------------------------------------------------------------------------

#: The host side of the veth pair.  A /30 gives exactly two usable addresses.
HOST_IP: Final = "10.213.0.1"
NAMESPACE_IP: Final = "10.213.0.2"
LINK_PREFIX: Final = 30
LINK_NETWORK: Final = "10.213.0.0/30"

#: Interface and namespace name prefixes.  ``IFNAMSIZ`` is 16 bytes including
#: the terminating NUL, so ``pfh-`` plus eight hex characters is safe.
NAMESPACE_PREFIX: Final = "pf-"
HOST_VETH_PREFIX: Final = "pfh-"
NS_VETH_PREFIX: Final = "pfv-"
SESSION_ID_LENGTH: Final = 8

#: nftables table names.  The namespace table is isolated by the namespace;
#: the host tables are singletons because privacyFox runs one session at a
#: time.
NS_TABLE: Final = "pf"
HOST_GUARD_TABLE: Final = "pf_guard"
HOST_NAT_TABLE: Final = "pf_nat"
HOST_PANIC_TABLE: Final = "pf_panic"

#: nftables chain priorities.  ``filter`` and ``srcnat`` are the standard
#: values; spelling them out makes the generated rules easier to review.
FILTER_PRIORITY: Final = 0
SRCNAT_PRIORITY: Final = 100

#: Traffic that is never allowed inside the sandbox, even to an allow-listed
#: address.  DNS is resolved on the host before lockdown and pinned through
#: ``/etc/hosts``; nothing inside the namespace needs port 53.
BLOCKED_PORTS: Final = (53,)

#: Ports that a browser proxy endpoint normally uses.  Profiles may narrow
#: this list, but these are the defaults for a profile that only names IPs.
DEFAULT_PROXY_PORTS: Final = (80, 443, 8080, 8443)

#: sysctl used to make the namespace fail closed for IPv6.
IPV6_DISABLE_SYSCTLS: Final = (
    "net.ipv6.conf.all.disable_ipv6",
    "net.ipv6.conf.default.disable_ipv6",
    "net.ipv6.conf.lo.disable_ipv6",
)

IPV4_FORWARD_SYSCTL: Final = Path("/proc/sys/net/ipv4/ip_forward")

# ---------------------------------------------------------------------------
# Firefox integration
# ---------------------------------------------------------------------------

FIREFOX_BINARY_CANDIDATES: Final = (
    "/usr/lib/firefox/firefox",
    "/usr/bin/firefox",
    "/opt/firefox/firefox",
)

#: Environment variables that would let the host leak state into Firefox or
#: point it at a different display / profile.  They are cleared before exec.
SCRUBBED_ENVIRONMENT: Final = (
    "DBUS_SESSION_BUS_ADDRESS",
    "DESKTOP_STARTUP_ID",
    "DISPLAY",
    "FIREFOX_DEBUG",
    "GDK_BACKEND",
    "HOME",
    "LANG",
    "LANGUAGE",
    "LOGNAME",
    "MOZ_CRASHREPORTER",
    "MOZ_CRASHREPORTER_URL",
    "MOZ_ENABLE_WAYLAND",
    "MOZ_FAKE_NO_SANDBOX",
    "MOZ_LOG",
    "MOZ_LOG_FILE",
    "PATH",
    "PULSE_SERVER",
    "QT_QPA_PLATFORM",
    "SESSION_MANAGER",
    "SSH_AUTH_SOCK",
    "TMPDIR",
    "USER",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
)

#: Variables that must survive because they are required to reach the display
#: server.  They are copied explicitly, never inherited wholesale.
DISPLAY_ENVIRONMENT: Final = (
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
)

#: Locale is fixed so that ``navigator.language`` and ``Intl`` do not reveal
#: the host locale.  A single, common value is used for every session; the
#: project deliberately does not randomise it.
FIXED_LANGUAGE: Final = "en-US"
FIXED_LOCALE: Final = "en_US.UTF-8"
FIXED_TIMEZONE: Final = "UTC"

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

#: Endpoints used to determine the real and the tunneled exit address.  They
#: are contacted by the *host* for the real address and by the verifier
#: extension for the tunneled address.  No user identifier is sent.
IP_ECHO_ENDPOINTS: Final = (
    "https://api.ipify.org?format=text",
    "https://ifconfig.me/ip",
    "https://icanhazip.com/",
)

VERIFIER_ADDON_ID: Final = "verifier@privacyfox.io.github"
INSPECTOR_ADDON_ID: Final = "inspector@privacyfox.local"
INSPECTOR_XPI_FILENAME: Final = "inspector.xpi"
UBLOCK_ADDON_ID: Final = "uBlock0@raymondhill.net"
UBLOCK_XPI_FILENAME: Final = "ublock-origin.xpi"
NATIVE_HOST_NAME: Final = "io.github.privacyfox.verifier"
SYSTEM_VERIFIER_HOST: Final = Path("/usr/lib/privacyfox/privacyfox-verifier-host")
VERIFY_REQUEST_FILENAME: Final = "verify.request"
VERIFICATION_FILENAME: Final = "verification.json"
ENV_SESSION_DIR: Final = "PRIVACYFOX_SESSION_DIR"

#: How long the GUI waits for a verifier answer before declaring the session
#: unverified.  The session stays fail-closed while waiting.
VERIFY_TIMEOUT_SECONDS: Final = 20

# ---------------------------------------------------------------------------
# Process control
# ---------------------------------------------------------------------------

#: Grace period between SIGTERM and SIGKILL when stopping Firefox.
TERM_GRACE_SECONDS: Final = 5.0

#: Maximum time a single ``ip``/``nft`` invocation may take.
COMMAND_TIMEOUT_SECONDS: Final = 30.0
