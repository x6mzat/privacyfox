from __future__ import annotations

from pathlib import Path

from privacyfox.platforms.windows import wfp_session


class _FakeProc:
    def __init__(self, polls):
        self._polls = list(polls)
        self.terminated = False
        self.killed = False

    def poll(self):
        if not self._polls:
            return self._polls[-1]
        return self._polls.pop(0)

    def wait(self, timeout=None):
        if self._polls:
            code = self._polls.pop(0)
            return 0 if code is None else code
        return 0

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


def test_wait_firefox_with_enforcer_guard_fails_closed(monkeypatch, tmp_path: Path) -> None:
    firefox = _FakeProc([None, None])  # still running
    enforcer = _FakeProc([None, 1])   # exits unexpectedly
    killed = {"profile": None}

    monkeypatch.setattr(wfp_session.time, "sleep", lambda _s: None)
    monkeypatch.setattr(wfp_session, "terminate_firefox_for_profile", lambda p: killed.__setitem__("profile", p) or True)

    code = wfp_session._wait_firefox_with_enforcer_guard(firefox, enforcer, tmp_path)

    assert code == 1
    assert killed["profile"] == tmp_path


def test_wait_firefox_with_enforcer_guard_normal_exit(monkeypatch, tmp_path: Path) -> None:
    firefox = _FakeProc([0])
    enforcer = _FakeProc([None, None])

    monkeypatch.setattr(wfp_session.time, "sleep", lambda _s: None)
    monkeypatch.setattr(wfp_session, "wait_for_firefox_exit", lambda _ff, _p: 0)

    code = wfp_session._wait_firefox_with_enforcer_guard(firefox, enforcer, tmp_path)

    assert code == 0
