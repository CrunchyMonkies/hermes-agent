"""Central group & permission registry for cross-profile calls.

This module governs whether one Hermes profile may *call* another — i.e.
assign it a Kanban task, schedule a cron job that runs as it, invoke the
``call_profile`` tool against it, or write into its profile-scoped
directories. It sits beside :mod:`agent.file_safety` and deliberately
mirrors the shape of :mod:`gateway.slash_access`: a frozen policy
dataclass, pure coercion helpers, a disk loader with an mtime cache, and a
single ``can_call`` decision function.

Registry file: ``<root>/groups.yaml``
-------------------------------------
``<root>`` is the **shared Hermes root** (the parent of any profile), the
same dir resolved by :func:`hermes_constants.get_default_hermes_root`. All
profiles — even when each runs its own gateway process — share this one
file, so every gateway reads the same policy.

::

    # Optional. Absent / empty / unparseable => gating disabled (all calls allowed).
    groups:
      research: [researcher-a, researcher-b]
      writers:  [writer, editor]
      trusted:  [orchestrator, research, writers]   # groups may reference groups
    policies:
      orchestrator: ["*"]          # may call anyone
      researcher-a: [writers]      # may only call the writers group
      writer:       []             # may call no one
      research:     [writers]      # group-as-caller: applies to every member
    default_policy: deny           # "deny" | "allow"; OMITTED => "allow"

Resolution semantics
--------------------
* **Enabled** only when the file exists, parses, and has a non-empty
  ``policies`` map. Otherwise :meth:`ProfileCallPolicy.can_call` returns
  ``True`` for everything (backward compatible — existing installs are
  unaffected until an operator opts in).
* **Caller lookup**: ``policies[caller]`` directly, else the union of the
  allow-lists of every group the caller belongs to, else ``default_policy``
  (which itself defaults to ``allow`` when the key is omitted, so an
  enabled-but-partial config stays permissive unless the operator writes
  ``default_policy: deny``).
* **Wildcard** ``"*"`` in an allow-list means "any callee allowed".
* **Group references** inside allow-lists (and inside other groups) expand
  transitively to member profiles, with a cycle guard.
* **Self-calls** (``caller == callee``) are *always* allowed, before any
  policy lookup — a profile fanning work out to itself (the common Kanban
  pattern) must never be blocked.
* **Normalization**: every profile / group / member name is run through
  :func:`hermes_cli.profiles.normalize_profile_name` (lowercase, ``Default``
  → ``default``). ``"*"`` is preserved verbatim.
* **Existence is not checked here** — an allow-list naming a non-existent
  profile is harmless; the dispatcher's ``profile_exists`` check is the
  authority on whether a profile can actually be spawned.

Honest scope
-----------
This is a **policy guardrail / confusion-reducer, NOT a security
boundary**. Every gateway runs as the same OS user on the same host, so a
profile can bypass this via the terminal tool (``hermes -p <other>``), by
writing ``kanban.db`` directly, or by editing ``groups.yaml``. Treat it the
same way as the cross-profile write soft-guard in :mod:`agent.file_safety`.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, FrozenSet, Iterable, Mapping, Optional


__all__ = [
    "ProfileCallPolicy",
    "policy_from_mapping",
    "load_policy",
    "can_call",
]


# ---------------------------------------------------------------------------
# Name normalization
# ---------------------------------------------------------------------------

def _norm_name(raw: Any) -> Optional[str]:
    """Canonicalize a single profile / group / member name.

    Returns ``"*"`` verbatim for the wildcard, the normalized lowercase id
    for everything else, or ``None`` for empties so callers can drop them.
    Never raises — falls back to a plain ``str.strip().lower()`` if the
    profile normalizer rejects the input.
    """
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s == "*":
        return "*"
    try:
        from hermes_cli.profiles import normalize_profile_name  # local: avoid cycles
        return normalize_profile_name(s)
    except Exception:
        return s.lower()


def _coerce_name_list(raw: Any) -> FrozenSet[str]:
    """Normalize a YAML list/scalar/CSV of names into a frozenset.

    Mirrors ``gateway.slash_access._coerce_id_list``. Accepts ``None``, a
    list/tuple/set, a comma-separated string, or a bare scalar.
    """
    if raw is None:
        return frozenset()
    if isinstance(raw, (list, tuple, set, frozenset)):
        items: Iterable[Any] = raw
    elif isinstance(raw, str):
        items = (s for s in raw.split(",") if s.strip())
    else:
        items = (raw,)
    out: list[str] = []
    for it in items:
        n = _norm_name(it)
        if n:
            out.append(n)
    return frozenset(out)


def _expand_groups(raw_groups: Any) -> dict[str, FrozenSet[str]]:
    """Expand a ``groups`` mapping into ``name -> frozenset(profile members)``.

    Members may reference other groups; expansion is transitive with a
    ``visited`` cycle guard so ``a -> b -> a`` terminates. The wildcard is
    not a valid group member and is dropped during expansion.
    """
    if not isinstance(raw_groups, Mapping):
        return {}

    # Raw token sets keyed by normalized group name.
    raw: dict[str, FrozenSet[str]] = {}
    for gname, members in raw_groups.items():
        key = _norm_name(gname)
        if key and key != "*":
            raw[key] = _coerce_name_list(members)

    def resolve(name: str, visited: set[str]) -> FrozenSet[str]:
        if name in visited:
            return frozenset()
        visited.add(name)
        members: set[str] = set()
        for token in raw.get(name, frozenset()):
            if token == "*":
                continue
            if token in raw:
                # Nested group reference — expand it too.
                members |= resolve(token, visited)
            else:
                members.add(token)
        return frozenset(members)

    return {name: resolve(name, set()) for name in raw}


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProfileCallPolicy:
    """Resolved cross-profile call policy loaded from ``groups.yaml``.

    ``groups`` maps a group name to its fully-expanded profile members.
    ``policies`` maps a caller (profile *or* group name) to the raw set of
    allowed callee tokens (profile names, group names, or ``"*"``). Tokens
    are expanded lazily in :meth:`can_call` so a group can appear on either
    side of a policy.
    """

    enabled: bool
    groups: Mapping[str, FrozenSet[str]]
    policies: Mapping[str, FrozenSet[str]]
    default_allow: bool

    def _allowed_tokens_for(self, caller: str) -> FrozenSet[str]:
        """Union of allow-list tokens that apply to ``caller``.

        Combines the caller's own policy entry with the entries of every
        group the caller is a member of (group-as-caller).
        """
        tokens: set[str] = set()
        direct = self.policies.get(caller)
        if direct is not None:
            tokens |= set(direct)
        for gname, members in self.groups.items():
            if caller in members:
                entry = self.policies.get(gname)
                if entry is not None:
                    tokens |= set(entry)
        return frozenset(tokens)

    def _expand_callees(self, tokens: FrozenSet[str]) -> tuple[bool, FrozenSet[str]]:
        """Expand allow-list tokens into ``(wildcard, concrete_callees)``."""
        if "*" in tokens:
            return True, frozenset()
        callees: set[str] = set()
        for token in tokens:
            members = self.groups.get(token)
            if members is not None:
                callees |= set(members)
            else:
                callees.add(token)
        return False, frozenset(callees)

    def can_call(self, caller: Optional[str], callee: Optional[str]) -> bool:
        """Return whether ``caller`` may call ``callee``.

        Short-circuits ``True`` when gating is disabled or for self-calls.
        """
        if not self.enabled:
            return True
        c = _norm_name(caller)
        t = _norm_name(callee)
        if not t:
            # No identifiable target — nothing to gate.
            return True
        if c is not None and c == t:
            return True  # self-call always allowed

        # Caller present in policy (directly or via group membership)?
        matched = False
        if c is not None:
            if c in self.policies:
                matched = True
            else:
                matched = any(c in members for members in self.groups.values())
        if not matched:
            return self.default_allow

        wildcard, callees = self._expand_callees(self._allowed_tokens_for(c))
        if wildcard:
            return True
        return t in callees


def _coerce_default_allow(raw: Any) -> bool:
    """Interpret ``default_policy``. Omitted / unknown => allow."""
    if raw is None:
        return True
    s = str(raw).strip().lower()
    if s in ("deny", "denied", "block", "blocked", "false", "no", "off"):
        return False
    return True


def policy_from_mapping(data: Any) -> ProfileCallPolicy:
    """Build a :class:`ProfileCallPolicy` from a parsed mapping.

    Pure and disk-free so it is trivially unit-testable. A missing /
    non-mapping ``data`` or an empty ``policies`` map yields a disabled
    (allow-everything) policy.
    """
    if not isinstance(data, Mapping):
        return ProfileCallPolicy(
            enabled=False, groups={}, policies={}, default_allow=True
        )

    groups = _expand_groups(data.get("groups"))

    raw_policies = data.get("policies")
    policies: dict[str, FrozenSet[str]] = {}
    if isinstance(raw_policies, Mapping):
        for caller, callees in raw_policies.items():
            key = _norm_name(caller)
            if key and key != "*":
                policies[key] = _coerce_name_list(callees)

    enabled = bool(policies)
    default_allow = _coerce_default_allow(data.get("default_policy"))
    return ProfileCallPolicy(
        enabled=enabled,
        groups=groups,
        policies=policies,
        default_allow=default_allow,
    )


# ---------------------------------------------------------------------------
# Disk loader (mtime-cached, fail-open)
# ---------------------------------------------------------------------------

_REGISTRY_FILENAME = "groups.yaml"
_DISABLED_POLICY = ProfileCallPolicy(
    enabled=False, groups={}, policies={}, default_allow=True
)

_cache_lock = threading.Lock()
# path -> (cache_key, policy). cache_key is (mtime_ns, size) or None for "missing".
_cache: dict[str, tuple[Any, ProfileCallPolicy]] = {}


def _registry_path(root: Optional[Path]) -> Path:
    if root is None:
        try:
            from hermes_constants import get_default_hermes_root  # local: avoid cycles
            root = get_default_hermes_root()
        except Exception:
            root = Path("~/.hermes").expanduser()
    return Path(root) / _REGISTRY_FILENAME


def load_policy(root: Optional[Path] = None) -> ProfileCallPolicy:
    """Load (and cache) the policy from ``<root>/groups.yaml``.

    Caches on the file's ``(mtime_ns, size)`` so edits are picked up on the
    next call without a restart, and re-reads are cheap. Any error (missing
    file, parse failure, import failure) fails open to a disabled policy and
    never raises into the tool / dispatch path.
    """
    path = _registry_path(root)
    key = str(path)

    try:
        st = path.stat()
        cache_key: Any = (st.st_mtime_ns, st.st_size)
    except OSError:
        cache_key = None  # missing / unreadable

    with _cache_lock:
        cached = _cache.get(key)
        if cached is not None and cached[0] == cache_key:
            return cached[1]

    if cache_key is None:
        policy = _DISABLED_POLICY
    else:
        try:
            import yaml  # local import, matches repo convention
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            policy = policy_from_mapping(data)
        except Exception:
            policy = _DISABLED_POLICY

    with _cache_lock:
        _cache[key] = (cache_key, policy)
    return policy


def can_call(
    caller: Optional[str],
    callee: Optional[str],
    *,
    root: Optional[Path] = None,
) -> bool:
    """Convenience wrapper: load the policy and evaluate ``caller -> callee``."""
    return load_policy(root).can_call(caller, callee)
