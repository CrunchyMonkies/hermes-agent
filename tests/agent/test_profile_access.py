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


# ---------------------------------------------------------------------------
# Negative / adversarial inputs — resolver must not crash and must fail safe
# ---------------------------------------------------------------------------


class TestPolicyNegatives:
    def test_none_callee_is_allowed(self):
        # No identifiable target => nothing to gate, even under deny.
        p = policy_from_mapping({"policies": {"a": []}, "default_policy": "deny"})
        assert p.can_call("a", None) is True

    def test_empty_callee_is_allowed(self):
        p = policy_from_mapping({"policies": {"a": []}, "default_policy": "deny"})
        assert p.can_call("a", "") is True
        assert p.can_call("a", "   ") is True

    def test_none_caller_denied_under_default_deny(self):
        # An unidentifiable caller is unmatched => falls to default_policy.
        p = policy_from_mapping({"policies": {"a": ["b"]}, "default_policy": "deny"})
        assert p.can_call(None, "x") is False

    def test_none_caller_allowed_when_default_omitted(self):
        p = policy_from_mapping({"policies": {"a": ["b"]}})  # default omitted => allow
        assert p.can_call(None, "x") is True

    def test_groups_not_a_mapping_does_not_crash(self):
        # A YAML author who writes `groups: [a, b]` (a list) must not break it.
        p = policy_from_mapping({
            "groups": ["a", "b"],
            "policies": {"a": ["b"]},
            "default_policy": "deny",
        })
        assert p.enabled is True
        assert p.can_call("a", "b") is True
        assert p.can_call("a", "c") is False

    def test_groups_scalar_does_not_crash(self):
        p = policy_from_mapping({
            "groups": "nonsense",
            "policies": {"a": ["b"]},
            "default_policy": "deny",
        })
        assert p.can_call("a", "b") is True

    def test_policies_value_csv_string_is_split(self):
        # `a: "b, c"` should be treated as two callees, not one weird name.
        p = policy_from_mapping({"policies": {"a": "b, c"}, "default_policy": "deny"})
        assert p.can_call("a", "b") is True
        assert p.can_call("a", "c") is True
        assert p.can_call("a", "d") is False

    def test_policies_value_bare_scalar_does_not_crash(self):
        p = policy_from_mapping({"policies": {"a": "b"}, "default_policy": "deny"})
        assert p.can_call("a", "b") is True
        assert p.can_call("a", "c") is False

    def test_policies_value_int_does_not_crash(self):
        # A non-string scalar is coerced to a single token; the point is it
        # must not raise and must not silently allow everything.
        p = policy_from_mapping({"policies": {"a": 5}, "default_policy": "deny"})
        assert p.can_call("a", "b") is False
        assert p.can_call("a", "5") is True

    def test_wildcard_as_group_member_is_dropped(self):
        # "*" inside a group must NOT turn a group grant into call-anyone.
        p = policy_from_mapping({
            "groups": {"g": ["*", "x"]},
            "policies": {"caller": ["g"]},
            "default_policy": "deny",
        })
        assert p.can_call("caller", "x") is True
        assert p.can_call("caller", "anyone-else") is False

    def test_wildcard_as_policy_key_is_dropped(self):
        # A policy keyed on "*" is ignored; with nothing else, gating is off.
        p = policy_from_mapping({"policies": {"*": ["x"]}})
        assert p.enabled is False
        assert p.can_call("whoever", "x") is True  # disabled => allow-all

    def test_default_policy_variants_map_to_deny(self):
        # Recognized deny keywords (case-insensitive). Note False -> str "false".
        for raw in ("DENY", "Deny", "block", "blocked", "no", "off", "false", False):
            p = policy_from_mapping({"policies": {"a": ["b"]}, "default_policy": raw})
            assert p.can_call("stranger", "b") is False, raw

    def test_default_policy_unknown_values_map_to_allow(self):
        # Anything not a recognized deny keyword stays permissive — including
        # the int 0 (str "0" is not a deny keyword), so a config must spell out
        # "deny" to lock down unlisted callers.
        for raw in ("banana", "allow", "yes", 1, 0, True):
            p = policy_from_mapping({"policies": {"a": ["b"]}, "default_policy": raw})
            assert p.can_call("stranger", "b") is True, raw

    def test_allow_lists_union_no_deny_token(self):
        # A caller listed directly with [] CANNOT be "denied" if a group it
        # belongs to grants access — allow-lists union; there is no deny token.
        p = policy_from_mapping({
            "groups": {"team": ["caller"]},
            "policies": {"caller": [], "team": ["target"]},
            "default_policy": "deny",
        })
        assert p.can_call("caller", "target") is True

    def test_caller_matched_only_via_empty_group_is_denied(self):
        # Caller is a member of a group, but that group's allow-list is empty
        # => matched, but nothing allowed => denied (not default_policy).
        p = policy_from_mapping({
            "groups": {"team": ["caller"]},
            "policies": {"team": []},
            "default_policy": "allow",
        })
        assert p.can_call("caller", "target") is False


# ---------------------------------------------------------------------------
# load_policy negatives — malformed files, dir-not-file, cache transitions
# ---------------------------------------------------------------------------


class TestLoadPolicyNegatives:
    def test_empty_file_is_disabled(self, tmp_path):
        (tmp_path / "groups.yaml").write_text("")
        p = load_policy(root=tmp_path)
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_top_level_list_is_disabled(self, tmp_path):
        (tmp_path / "groups.yaml").write_text("- a\n- b\n")
        p = load_policy(root=tmp_path)
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_groups_yaml_is_a_directory_fails_open(self, tmp_path):
        # A directory at the registry path => open() raises => fail-open.
        (tmp_path / "groups.yaml").mkdir()
        p = load_policy(root=tmp_path)
        assert p.enabled is False
        assert p.can_call("a", "b") is True

    def test_missing_then_present_is_picked_up(self, tmp_path):
        # First load on an absent file is disabled (cache_key None)...
        assert load_policy(root=tmp_path).enabled is False
        # ...then creating it must enable on the next load (None -> real key).
        _write_groups(tmp_path, """
            policies:
              a: [b]
            default_policy: deny
        """)
        p = load_policy(root=tmp_path)
        assert p.enabled is True
        assert p.can_call("a", "c") is False

    def test_present_then_missing_reverts_to_disabled(self, tmp_path):
        _write_groups(tmp_path, """
            policies:
              a: [b]
            default_policy: deny
        """)
        assert load_policy(root=tmp_path).enabled is True
        (tmp_path / "groups.yaml").unlink()
        p = load_policy(root=tmp_path)
        assert p.enabled is False
        assert p.can_call("a", "c") is True
