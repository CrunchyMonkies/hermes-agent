"""Cross-profile permission enforcement for cron jobs (Site C).

A cron job with a ``profile`` set runs under that profile's config/.env — a
cross-profile invocation. The cronjob tool gates create/update against the
central registry (<root>/groups.yaml). Caller identity is the active profile
(``default`` here, since HERMES_HOME is the root).
"""
from __future__ import annotations

import json
import textwrap

import pytest


@pytest.fixture()
def cron_home(tmp_path, monkeypatch):
    root = tmp_path / "hermes-root"
    (root / "profiles" / "support").mkdir(parents=True)
    (root / "cron").mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(root))
    monkeypatch.delenv("HERMES_PROFILE", raising=False)
    monkeypatch.setattr("cron.jobs.CRON_DIR", root / "cron")
    monkeypatch.setattr("cron.jobs.JOBS_FILE", root / "cron" / "jobs.json")
    monkeypatch.setattr("cron.jobs.OUTPUT_DIR", root / "cron" / "output")
    return root


def _write_groups(root, text):
    (root / "groups.yaml").write_text(textwrap.dedent(text))


class TestCronCreateProfilePolicy:
    def test_no_registry_allows(self, cron_home):
        from tools.cronjob_tools import cronjob
        res = json.loads(cronjob(
            action="create", prompt="hi", schedule="every 1h", profile="support"
        ))
        assert res.get("success") is True

    def test_denied_cross_profile(self, cron_home):
        _write_groups(cron_home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.cronjob_tools import cronjob
        res = json.loads(cronjob(
            action="create", prompt="hi", schedule="every 1h", profile="support"
        ))
        assert res.get("error")
        assert "permission denied" in res["error"].lower()

    def test_no_profile_unaffected(self, cron_home):
        _write_groups(cron_home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.cronjob_tools import cronjob
        res = json.loads(cronjob(
            action="create", prompt="hi", schedule="every 1h"
        ))
        assert res.get("success") is True

    def test_self_profile_exempt_under_deny(self, cron_home):
        # Scheduling a job as the active profile itself is a self-call and is
        # exempt even when default may call no one.
        _write_groups(cron_home, """
            policies:
              default: []
            default_policy: deny
        """)
        from tools.cronjob_tools import cronjob
        res = json.loads(cronjob(
            action="create", prompt="hi", schedule="every 1h", profile="default"
        ))
        assert res.get("success") is True, res

    def test_allowed_when_granted(self, cron_home):
        _write_groups(cron_home, """
            policies:
              default: [support]
            default_policy: deny
        """)
        from tools.cronjob_tools import cronjob
        res = json.loads(cronjob(
            action="create", prompt="hi", schedule="every 1h", profile="support"
        ))
        assert res.get("success") is True


class TestCronUpdateProfilePolicy:
    def test_update_denied_cross_profile(self, cron_home):
        from tools.cronjob_tools import cronjob
        created = json.loads(cronjob(
            action="create", prompt="x", schedule="every 1h"
        ))
        _write_groups(cron_home, """
            policies:
              default: []
            default_policy: deny
        """)
        res = json.loads(cronjob(
            action="update", job_id=created["job_id"], profile="support"
        ))
        assert res.get("error")
        assert "permission denied" in res["error"].lower()

    def test_update_clear_profile_exempt(self, cron_home):
        # Clearing the profile (empty string) is not a cross-profile call.
        from tools.cronjob_tools import cronjob
        created = json.loads(cronjob(
            action="create", prompt="x", schedule="every 1h"
        ))
        _write_groups(cron_home, """
            policies:
              default: []
            default_policy: deny
        """)
        res = json.loads(cronjob(
            action="update", job_id=created["job_id"], profile=""
        ))
        assert res.get("error") is None or res.get("success") is True
