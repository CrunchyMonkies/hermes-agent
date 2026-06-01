"""Unit tests for agent.profile_access — the cross-profile call permission registry.

Tests the pure policy resolver (policy_from_mapping / can_call) and the
mtime-cached disk loader (load_policy). Enforcement-site integration lives in
tests/tools/test_profile_call_policy.py, tests/cron/test_cronjob_profile_policy.py,
and tests/hermes_cli/test_kanban_dispatch_policy.py.
"""
from __future__ import annotations

import textwrap

import pytest

from agent.profile_access import (
    ProfileCallPolicy,
    can_call,
    load_policy,
    policy_from_mapping,
)


# ---------------------------------------------------------------------------
# policy_from_mapping — resolution semantics
# ---------------------------------------------------------------------------


class TestPolicyFromMapping:
    def test_empty_is_disabled_and_allows_everything(self):
        p = policy_from_mapping({})
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_none_is_disabled(self):
        p = policy_from_mapping(None)
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_empty_policies_map_stays_disabled(self):
        # groups present but no policies => nothing to gate.
        p = policy_from_mapping({"groups": {"g": ["a"]}})
        assert p.enabled is False
        assert p.can_call("x", "y") is True

    def test_self_call_always_allowed(self):
        p = policy_from_mapping({"policies": {"writer": []}, "default_policy": "deny"})
        assert p.enabled is True
        # writer may call no one — but may always call itself.
        assert p.can_call("writer", "writer") is True
        assert p.can_call("writer", "editor") is False

    def test_wildcard_allows_any_callee(self):
        p = policy_from_mapping({"policies": {"orchestrator": ["*"]}})
        assert p.can_call("orchestrator", "anyone-at-all") is True

    def test_direct_allow_and_deny(self):
        p = policy_from_mapping(
            {"policies": {"a": ["b"]}, "default_policy": "deny"}
        )
        assert p.can_call("a", "b") is True
        assert p.can_call("a", "c") is False

    def test_group_as_callee_expansion(self):
        p = policy_from_mapping({
            "groups": {"writers": ["writer", "editor"]},
            "policies": {"researcher-a": ["writers"]},
            "default_policy": "deny",
        })
        assert p.can_call("researcher-a", "writer") is True
        assert p.can_call("researcher-a", "editor") is True
        assert p.can_call("researcher-a", "someone-else") is False

    def test_group_as_caller_applies_to_members(self):
        p = policy_from_mapping({
            "groups": {"research": ["researcher-a", "researcher-b"],
                       "writers": ["writer"]},
            "policies": {"research": ["writers"]},
            "default_policy": "deny",
        })
        # Both members inherit the group's allow-list.
        assert p.can_call("researcher-a", "writer") is True
        assert p.can_call("researcher-b", "writer") is True

    def test_transitive_group_expansion(self):
        p = policy_from_mapping({
            "groups": {"inner": ["z"], "outer": ["inner", "y"]},
            "policies": {"caller": ["outer"]},
            "default_policy": "deny",
        })
        assert p.can_call("caller", "z") is True  # via inner
        assert p.can_call("caller", "y") is True

    def test_group_cycle_terminates(self):
        # a -> b -> a must not infinite-loop; members still resolve.
        p = policy_from_mapping({
            "groups": {"a": ["b", "p"], "b": ["a", "q"]},
            "policies": {"caller": ["a"]},
            "default_policy": "deny",
        })
        assert p.can_call("caller", "p") is True
        assert p.can_call("caller", "q") is True

    def test_case_normalization(self):
        p = policy_from_mapping({
            "groups": {"Writers": ["Writer"]},
            "policies": {"Researcher-A": ["Writers"]},
            "default_policy": "deny",
        })
        assert p.can_call("researcher-a", "writer") is True
        assert p.can_call("RESEARCHER-A", "WRITER") is True

    def test_default_policy_deny(self):
        p = policy_from_mapping({"policies": {"a": ["b"]}, "default_policy": "deny"})
        # Unlisted caller is denied under default_policy: deny.
        assert p.can_call("stranger", "b") is False

    def test_default_policy_omitted_defaults_to_allow(self):
        p = policy_from_mapping({"policies": {"a": ["b"]}})
        # Listed caller still constrained...
        assert p.can_call("a", "c") is False
        # ...but unlisted caller is allowed (backward-compatible default).
        assert p.can_call("stranger", "anything") is True

    def test_explicit_empty_allow_list_denies(self):
        p = policy_from_mapping({"policies": {"writer": []}, "default_policy": "allow"})
        # Listed with empty list => may call no one (except self).
        assert p.can_call("writer", "editor") is False


# ---------------------------------------------------------------------------
# load_policy — disk + mtime cache + fail-open
# ---------------------------------------------------------------------------


def _write_groups(root, text):
    (root / "groups.yaml").write_text(textwrap.dedent(text))


class TestLoadPolicy:
    def test_missing_file_is_disabled(self, tmp_path):
        p = load_policy(root=tmp_path)
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_loads_from_disk(self, tmp_path):
        _write_groups(tmp_path, """
            policies:
              a: [b]
            default_policy: deny
        """)
        p = load_policy(root=tmp_path)
        assert p.enabled is True
        assert p.can_call("a", "b") is True
        assert p.can_call("a", "c") is False

    def test_mtime_cache_picks_up_edits(self, tmp_path):
        _write_groups(tmp_path, """
            policies:
              a: [b]
            default_policy: deny
        """)
        assert load_policy(root=tmp_path).can_call("a", "c") is False
        # Tighten/loosen: now a may call c too. Different content => different
        # size/mtime => cache invalidates.
        _write_groups(tmp_path, """
            policies:
              a: [b, c, d]
            default_policy: deny
        """)
        assert load_policy(root=tmp_path).can_call("a", "c") is True

    def test_unparseable_yaml_fails_open(self, tmp_path):
        (tmp_path / "groups.yaml").write_text("policies: [this is not a mapping\n")
        p = load_policy(root=tmp_path)
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_module_level_can_call_wrapper(self, tmp_path):
        _write_groups(tmp_path, """
            policies:
              a: []
            default_policy: deny
        """)
        assert can_call("a", "b", root=tmp_path) is False
        assert can_call("a", "a", root=tmp_path) is True  # self
