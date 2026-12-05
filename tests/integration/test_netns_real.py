"""Root-only integration tests.

These create real namespaces and nftables tables, so they are skipped unless
``PRIVACYFOX_INTEGRATION=1`` and the process is root.  They are meant to be
run from the leak-test runbook, not in a normal unit-test pass.

    sudo PRIVACYFOX_INTEGRATION=1 .venv/bin/pytest tests/integration -v
"""

from __future__ import annotations

import os

import pytest

from privacyfox.core.command import SubprocessRunner
from privacyfox.core.netns import NetworkManager, detect_uplink, list_namespaces
from privacyfox.models import NetworkLayout
from privacyfox.util import new_session_id

pytestmark = [pytest.mark.integration, pytest.mark.privileged]

_INTEGRATION = os.environ.get("PRIVACYFOX_INTEGRATION") == "1"
_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _require_integration() -> None:
    if not _INTEGRATION:
        pytest.skip("set PRIVACYFOX_INTEGRATION=1 to run root integration tests")
    if not _ROOT:
        pytest.skip("integration tests must run as root")


def test_namespace_lifecycle_and_default_drop() -> None:
    _require_integration()
    runner = SubprocessRunner()
    uplink = detect_uplink(runner)
    layout = NetworkLayout.for_session(new_session_id(), uplink)
    manager = NetworkManager(runner, layout)

    try:
        manager.create()
        assert layout.namespace in list_namespaces(runner)

        manager.install_firewall(["203.0.113.10"], [443])

        listing = runner.run(
            ("ip", "netns", "exec", layout.namespace, "nft", "list", "ruleset")
        )
        assert "policy drop" in listing.stdout
        assert "203.0.113.10" in listing.stdout
        assert "tcp dport 53 drop" in listing.stdout

        guard = runner.run(("nft", "list", "table", "inet", "pf_guard"))
        assert layout.host_veth in guard.stdout
    finally:
        manager.teardown()

    assert layout.namespace not in list_namespaces(runner)
    missing = runner.run(("nft", "list", "table", "inet", "pf_guard"), check=False)
    assert not missing.ok


def test_teardown_is_idempotent() -> None:
    _require_integration()
    runner = SubprocessRunner()
    uplink = detect_uplink(runner)
    layout = NetworkLayout.for_session(new_session_id(), uplink)
    manager = NetworkManager(runner, layout)
    manager.create()
    manager.install_firewall(["203.0.113.10"], [443])
    manager.teardown()
    manager.teardown()
