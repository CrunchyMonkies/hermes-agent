"""Integration tests for cross-profile call permission enforcement at the
tool surface: kanban_create (Site B), the call_profile tool (Site A, async +
sync), and the cross-profile write hard block (Site D).

The pure policy resolver is tested in tests/agent/test_profile_access.py; the
dispatcher chokepoint in tests/hermes_cli/test_kanban_dispatch_policy.py.
"""
from __future__ import annotations

import json
import sys
import tempfile
import textwrap
import threading
import time

import pytest


@pytest.fixture()
def kanban_home(monkeypatch):
    """Fresh HERMES_HOME (caller profile resolves to 'default') + clean board."""
    home = tempfile.mkdtemp(prefix="profile_call_policy_")
    monkeypatch.setenv("HERMES_HOME", home)
    monkeypatch.delenv("HERMES_PROFILE", raising=False)
    monkeypatch.delenv("HERMES_KANBAN_TASK", raising=False)
    for mod in list(sys.modules.keys()):
        if mod.startswith("hermes_cli") or mod.startswith("hermes_state") \
                or mod == "hermes_constants" or mod == "agent.profile_access":
            del sys.modules[mod]
    from hermes_cli import kanban_db
    with kanban_db.connect_closing() as conn:
        kanban_db.create_board(slug="default", name="Test")
    yield kanban_db, home


def _write_groups(home, text):
    from pathlib import Path
    (Path(home) / "groups.yaml").write_text(textwrap.dedent(text))


# ---------------------------------------------------------------------------
# Site B — kanban_create enqueue gate
# ---------------------------------------------------------------------------


class TestKanbanCreatePolicy:
    def test_no_registry_allows(self, kanban_home):
        from tools.kanban_tools import _handle_create
        res = json.loads(_handle_create(
            {"title": "t", "assignee": "researcher-a", "body": "b"}
        ))
        assert not res.get("error")
        assert res.get("task_id")

    def test_denied_cross_profile_assign(self, kanban_home):
        _, home = kanban_home
        _write_groups(home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.kanban_tools import _handle_create
        res = json.loads(_handle_create(
            {"title": "t", "assignee": "researcher-a", "body": "b"}
        ))
        assert res.get("error")
        assert "permission denied" in res["error"].lower()

    def test_self_assign_allowed_even_when_denied(self, kanban_home):
        _, home = kanban_home
        _write_groups(home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.kanban_tools import _handle_create
        res = json.loads(_handle_create(
            {"title": "t", "assignee": "default", "body": "b"}
        ))
        assert not res.get("error"), res

    def test_allowed_when_granted(self, kanban_home):
        _, home = kanban_home
        _write_groups(home, """
            policies:
              default: [researcher-a]
            default_policy: deny
        """)
        from tools.kanban_tools import _handle_create
        res = json.loads(_handle_create(
            {"title": "t", "assignee": "researcher-a", "body": "b"}
        ))
        assert not res.get("error"), res
        assert res.get("task_id")


# ---------------------------------------------------------------------------
# Site A — call_profile tool (async + sync)
# ---------------------------------------------------------------------------


class TestCallProfile:
    def test_requires_profile_and_goal(self, kanban_home):
        from tools.kanban_tools import _handle_call_profile
        assert json.loads(_handle_call_profile({"goal": "g"})).get("error")
        assert json.loads(_handle_call_profile({"profile": "p"})).get("error")

    def test_denied(self, kanban_home):
        _, home = kanban_home
        _write_groups(home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.kanban_tools import _handle_call_profile
        res = json.loads(_handle_call_profile(
            {"profile": "researcher-a", "goal": "do it"}
        ))
        assert res.get("error")
        assert "permission denied" in res["error"].lower()

    def test_async_returns_task_id_immediately(self, kanban_home):
        from tools.kanban_tools import _handle_call_profile
        res = json.loads(_handle_call_profile(
            {"profile": "researcher-a", "goal": "do it", "body": "spec"}
        ))
        assert not res.get("error"), res
        assert res.get("task_id")
        assert res.get("mode") == "async"
        assert res.get("assignee") == "researcher-a"

    def test_sync_timeout_degrades_to_async(self, kanban_home):
        # No dispatcher running => the task never completes; with a short
        # timeout the sync call returns the task id with a note.
        from tools.kanban_tools import _handle_call_profile
        res = json.loads(_handle_call_profile(
            {"profile": "researcher-a", "goal": "do it",
             "wait": True, "timeout_seconds": 1}
        ))
        assert not res.get("error"), res
        assert res.get("task_id")
        assert res.get("mode") == "async"
        assert "still running" in (res.get("note") or "").lower()

    def test_sync_returns_result_on_completion(self, kanban_home):
        kb, _home = kanban_home
        from tools.kanban_tools import _handle_call_profile

        # Background completer: once the enqueued task exists, mark it done
        # with a result — simulating the target profile finishing the work.
        stop = threading.Event()

        def completer():
            for _ in range(60):
                if stop.is_set():
                    return
                try:
                    with kb.connect_closing() as conn:
                        row = conn.execute(
                            "SELECT id FROM tasks WHERE assignee = ? "
                            "AND status NOT IN ('done','archived') LIMIT 1",
                            ("researcher-a",),
                        ).fetchone()
                        if row:
                            kb.complete_task(
                                conn, row["id"], result="ALL DONE",
                                summary="done",
                            )
                            return
                except Exception:
                    pass
                time.sleep(0.2)

        t = threading.Thread(target=completer, daemon=True)
        t.start()
        try:
            res = json.loads(_handle_call_profile(
                {"profile": "researcher-a", "goal": "do it",
                 "wait": True, "timeout_seconds": 20}
            ))
        finally:
            stop.set()
            t.join(timeout=5)

        assert not res.get("error"), res
        assert res.get("mode") == "sync"
        assert res.get("status") == "done"
        assert res.get("result") == "ALL DONE"

    def test_sync_blocked_returns_note_not_result(self, kanban_home):
        # A target that ends up blocked (intervention / failed run) must come
        # back as a note, not a result — the sync poll's blocked branch.
        kb, _home = kanban_home
        from tools.kanban_tools import _handle_call_profile

        stop = threading.Event()

        def blocker():
            for _ in range(60):
                if stop.is_set():
                    return
                try:
                    with kb.connect_closing() as conn:
                        row = conn.execute(
                            "SELECT id FROM tasks WHERE assignee = ? "
                            "AND status NOT IN ('done','archived','blocked') LIMIT 1",
                            ("researcher-a",),
                        ).fetchone()
                        if row:
                            kb.block_task(conn, row["id"], reason="needs a human")
                            return
                except Exception:
                    pass
                time.sleep(0.2)

        t = threading.Thread(target=blocker, daemon=True)
        t.start()
        try:
            res = json.loads(_handle_call_profile(
                {"profile": "researcher-a", "goal": "do it",
                 "wait": True, "timeout_seconds": 20}
            ))
        finally:
            stop.set()
            t.join(timeout=5)

        assert not res.get("error"), res
        assert res.get("mode") == "sync"
        assert res.get("status") == "blocked"
        assert res.get("note")
        assert res.get("result") is None

    def test_denied_call_enqueues_nothing(self, kanban_home):
        kb, home = kanban_home
        _write_groups(home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.kanban_tools import _handle_call_profile
        res = json.loads(_handle_call_profile(
            {"profile": "researcher-a", "goal": "do it"}
        ))
        assert res.get("error")
        # Denial happens before enqueue, so the board must be untouched.
        with kb.connect_closing() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE assignee = ?",
                ("researcher-a",),
            ).fetchone()
        assert row["n"] == 0

    def test_blank_profile_or_goal_is_rejected(self, kanban_home):
        from tools.kanban_tools import _handle_call_profile
        assert json.loads(_handle_call_profile(
            {"profile": "   ", "goal": "g"}
        )).get("error")
        assert json.loads(_handle_call_profile(
            {"profile": "researcher-a", "goal": "   "}
        )).get("error")


# ---------------------------------------------------------------------------
# Site D — cross-profile write hard block (policy beats cross_profile=True)
# ---------------------------------------------------------------------------


@pytest.fixture
def two_profile_home(tmp_path, monkeypatch):
    root = tmp_path / "fake-hermes"
    (root / "skills").mkdir(parents=True)
    coder = root / "profiles" / "coder"
    (coder / "skills").mkdir(parents=True)
    other = root / "profiles" / "other"
    (other / "skills" / "x").mkdir(parents=True)
    (other / "skills" / "x" / "SKILL.md").write_text("---\nname: x\n---\n")

    monkeypatch.setenv("HERMES_HOME", str(coder))
    import hermes_constants
    monkeypatch.setattr(hermes_constants, "get_default_hermes_root", lambda: root)
    import agent.file_safety as fs
    monkeypatch.setattr(fs, "_hermes_home_path", lambda: coder)
    monkeypatch.setattr(fs, "_hermes_root_path", lambda: root)
    # Ensure a fresh policy cache keyed on this root.
    if "agent.profile_access" in sys.modules:
        del sys.modules["agent.profile_access"]
    return root, coder, other


class TestCrossProfileWriteHardBlock:
    def test_policy_denies_even_with_cross_profile_true(self, two_profile_home):
        root, _coder, other = two_profile_home
        (root / "groups.yaml").write_text(textwrap.dedent("""
            policies:
              coder: []
            default_policy: deny
        """))
        from tools.file_tools import write_file_tool
        target = other / "skills" / "x" / "SKILL.md"
        original = target.read_text()
        res = json.loads(write_file_tool(
            str(target), "OVERWRITTEN", cross_profile=True
        ))
        assert res.get("error"), "policy block must beat cross_profile=True"
        assert "policy" in res["error"].lower()
        assert target.read_text() == original  # untouched

    def test_no_registry_soft_guard_still_bypassable(self, two_profile_home):
        # With no groups.yaml, behavior is unchanged: cross_profile=True works.
        _root, _coder, other = two_profile_home
        from tools.file_tools import write_file_tool
        target = other / "skills" / "x" / "SKILL.md"
        res = json.loads(write_file_tool(
            str(target), "user-directed", cross_profile=True
        ))
        assert not res.get("error"), res
        assert target.read_text() == "user-directed"

    def test_patch_tool_also_hard_blocked(self, two_profile_home):
        # The second wired call site (patch_tool) must enforce the same hard
        # block — cross_profile=True cannot bypass a denying policy.
        root, _coder, other = two_profile_home
        (root / "groups.yaml").write_text(textwrap.dedent("""
            policies:
              coder: []
            default_policy: deny
        """))
        from tools.file_tools import patch_tool
        target = other / "skills" / "x" / "SKILL.md"
        original = target.read_text()
        res = json.loads(patch_tool(
            mode="replace", path=str(target),
            old_string="name: x", new_string="name: hijacked",
            cross_profile=True,
        ))
        assert res.get("error"), "policy block must beat cross_profile=True in patch_tool"
        assert "policy" in res["error"].lower()
        assert target.read_text() == original  # untouched
