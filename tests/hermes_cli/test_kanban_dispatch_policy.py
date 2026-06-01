"""Dispatcher-side enforcement of the cross-profile call policy (Site E).

The dispatcher is the unbypassable chokepoint: even a task written straight
to the DB (or created before the policy tightened) is re-checked at spawn
time against ``<root>/groups.yaml`` using the task's persisted ``created_by``.
Denied tasks are parked in ``skipped_policy_denied`` and never spawned; a
NULL ``created_by`` (legacy/CLI) is exempt.
"""
from __future__ import annotations

import sys
import tempfile
import textwrap
from pathlib import Path

import pytest


@pytest.fixture()
def dispatch_home(monkeypatch):
    home = tempfile.mkdtemp(prefix="kanban_dispatch_policy_")
    monkeypatch.setenv("HERMES_HOME", home)
    monkeypatch.delenv("HERMES_PROFILE", raising=False)
    for mod in list(sys.modules.keys()):
        if mod.startswith("hermes_cli") or mod.startswith("hermes_state") \
                or mod == "hermes_constants" or mod == "agent.profile_access":
            del sys.modules[mod]
    # The assignee must be a real profile so it passes the profile_exists
    # filter and reaches the policy check.
    (Path(home) / "profiles" / "researcher-a").mkdir(parents=True)
    from hermes_cli import kanban_db
    with kanban_db.connect_closing() as conn:
        kanban_db.create_board(slug="default", name="Test")
    yield kanban_db, home


def _fake_spawn(*args, **kwargs):
    return 12345


def _write_groups(home, text):
    (Path(home) / "groups.yaml").write_text(textwrap.dedent(text))


def test_denied_task_is_parked_not_spawned(dispatch_home):
    kb, home = dispatch_home
    _write_groups(home, """
        policies:
          default: []
        default_policy: deny
    """)
    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="researcher-a", created_by="default",
        )
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)

    assert (tid, "default", "researcher-a") in res.skipped_policy_denied
    assert not res.spawned
    # Task stays ready for a later tick (after the policy changes).
    with kb.connect_closing() as conn:
        row = conn.execute("SELECT status FROM tasks WHERE id = ?", (tid,)).fetchone()
    assert row["status"] == "ready"
    # policy_denied event recorded once.
    with kb.connect_closing() as conn:
        evs = list(conn.execute(
            "SELECT kind FROM task_events WHERE task_id = ? AND kind = 'policy_denied'",
            (tid,),
        ))
    assert len(evs) == 1


def test_null_created_by_is_exempt(dispatch_home):
    kb, home = dispatch_home
    _write_groups(home, """
        policies:
          default: []
        default_policy: deny
    """)
    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="researcher-a", created_by=None,
        )
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)

    assert not res.skipped_policy_denied
    assert any(s[0] == tid for s in res.spawned)


def test_allowed_task_spawns(dispatch_home):
    kb, home = dispatch_home
    _write_groups(home, """
        policies:
          default: [researcher-a]
        default_policy: deny
    """)
    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="researcher-a", created_by="default",
        )
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)

    assert not res.skipped_policy_denied
    assert any(s[0] == tid for s in res.spawned)


def test_no_registry_dispatches_normally(dispatch_home):
    kb, _home = dispatch_home
    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="researcher-a", created_by="default",
        )
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)
    assert not res.skipped_policy_denied
    assert any(s[0] == tid for s in res.spawned)


def test_policy_denied_event_deduped_across_ticks(dispatch_home):
    # The task stays ready and is re-skipped every tick; the policy_denied
    # event must be emitted ONCE, not flood the log on each dispatch.
    kb, home = dispatch_home
    _write_groups(home, """
        policies:
          default: []
        default_policy: deny
    """)
    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="researcher-a", created_by="default",
        )
    for _ in range(2):
        with kb.connect_closing() as conn:
            res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)
        assert (tid, "default", "researcher-a") in res.skipped_policy_denied
        assert not res.spawned

    with kb.connect_closing() as conn:
        row = conn.execute(
            "SELECT status FROM tasks WHERE id = ?", (tid,)
        ).fetchone()
        evs = list(conn.execute(
            "SELECT kind FROM task_events WHERE task_id = ? AND kind = 'policy_denied'",
            (tid,),
        ))
    assert row["status"] == "ready"
    assert len(evs) == 1  # deduped, not one-per-tick


def test_nonexistent_assignee_filtered_before_policy(dispatch_home):
    # An assignee that is not a real profile is bucketed as non-spawnable by
    # the profile_exists filter, which runs BEFORE the policy gate — so it must
    # NOT land in skipped_policy_denied even though the policy would deny it.
    kb, home = dispatch_home
    _write_groups(home, """
        policies:
          default: []
        default_policy: deny
    """)
    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="ghost-profile", created_by="default",
        )
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)

    assert not any(s[0] == tid for s in res.skipped_policy_denied)
    assert tid in res.skipped_nonspawnable
    assert not res.spawned


def test_policy_layer_error_fails_open(dispatch_home, monkeypatch):
    # A crash inside the policy layer must never wedge dispatch — fail open and
    # spawn rather than park the task.
    kb, home = dispatch_home
    _write_groups(home, """
        policies:
          default: []
        default_policy: deny
    """)
    import agent.profile_access as pa

    def _boom(*a, **k):
        raise RuntimeError("policy layer exploded")

    monkeypatch.setattr(pa, "can_call", _boom)

    with kb.connect_closing() as conn:
        tid = kb.create_task(
            conn, title="t", assignee="researcher-a", created_by="default",
        )
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(conn, spawn_fn=_fake_spawn, dry_run=False)

    assert not res.skipped_policy_denied
    assert any(s[0] == tid for s in res.spawned)
