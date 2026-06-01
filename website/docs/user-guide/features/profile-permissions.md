---
sidebar_position: 13
title: "Profile Permissions (Groups)"
description: "Central groups & permissions controlling which profiles may call which — and the call_profile tool"
---

# Profile Permissions — Groups & Cross-Profile Calls

Hermes [profiles](../profiles.md) are isolated agents, but they don't work in
total isolation: one profile can hand work to another by assigning a
[Kanban](./kanban.md) task, scheduling a [cron job](./cron.md) that runs as
another profile, calling the new `call_profile` tool, or writing into another
profile's directories. **Profile permissions** put one opt-in policy layer in
front of all of those paths, so you can declare *which profiles are allowed to
call which*.

This is a **policy guardrail, not a security boundary** — see
[Scope & limitations](#scope--limitations) below.

## Quick start

Create `groups.yaml` in your **shared Hermes root** (`~/.hermes/groups.yaml` —
the parent of `~/.hermes/profiles/`):

```yaml
groups:
  research: [researcher-a, researcher-b]
  writers:  [writer, editor]

policies:
  orchestrator: ["*"]          # may call anyone
  research:     [writers]      # every researcher may call the writers group
  researcher-a: [writers]      # an individual profile rule
  writer:       []             # may call no one

default_policy: deny           # callers not listed above are denied
```

With this file in place:

- `orchestrator` can assign/call any profile.
- `researcher-a` and `researcher-b` can call `writer` and `editor` (via the
  `research` group), but nothing else.
- `writer` can call no one.
- Any other profile is denied (because `default_policy: deny`).

**No `groups.yaml` file = no gating.** Existing installs behave exactly as
before until you opt in by creating the file.

## How it resolves

| Rule | Behavior |
|------|----------|
| **No file / empty `policies`** | Gating disabled — every call allowed. |
| **Self-calls** (`A → A`) | Always allowed, before any policy lookup. |
| **Wildcard** `"*"` | Caller may call any profile. |
| **Group as callee** | `[writers]` expands to every member of `writers`. |
| **Group as caller** | A policy keyed on a group name applies to every member. |
| **Nested groups** | Groups may reference other groups (cycles are safe). |
| **Caller not listed** | Falls back to `default_policy` (`allow` if omitted). |
| **Empty allow-list** `[]` | Caller may call no one (except itself). |

Names are case-normalized (`Default` → `default`), so casing in `groups.yaml`
doesn't matter. Edits are picked up automatically on the next call — no restart.

## The `call_profile` tool

`call_profile` lets one profile call another to do work. It's a
permission-checked wrapper over the Kanban board: the target profile picks the
task up via its dispatcher and runs it under its own config, skills, and
memories.

It supports two modes:

- **Fire-and-forget (default):** returns a task id immediately; check progress
  later with `kanban_show`.
- **Wait for the result (`wait: true`):** blocks until the target finishes and
  returns its result inline. If it doesn't finish within `timeout_seconds`
  (default 300), the call degrades back to async and returns the task id so you
  can follow up — it does **not** cancel the target.

| Field | Required | Description |
|-------|----------|-------------|
| `profile` | ✅ | Target profile to call. |
| `goal` | ✅ | Short objective / task title. |
| `body` | | Full instructions, spec, acceptance criteria, links. |
| `priority` | | Dispatcher tiebreaker (higher = sooner). |
| `wait` | | Block for the result (default `false`). |
| `timeout_seconds` | | Max blocking time when `wait=true` (default 300). |

`call_profile` is part of the `kanban` toolset — a profile must have that
toolset enabled (orchestrator profiles do; dispatcher-spawned workers don't see
it). A target only runs the task if a dispatcher is active for it (its own
gateway, or any gateway running the shared dispatch loop); otherwise a
`wait=true` call simply times out and degrades to async.

## Enforcement points

The same policy is checked everywhere a cross-profile call can originate:

1. **`call_profile`** and **`kanban_create`** — checked when you enqueue, for
   immediate feedback.
2. **`cronjob`** — a job with a `profile` set runs *as* that profile; checked at
   create/update time.
3. **Cross-profile file writes** — writing into another profile's
   `skills/`/`plugins/`/`cron/`/`memories/` is denied when the policy forbids
   the call. Unlike the existing soft guard, this hard block is **not**
   bypassable with `cross_profile=true`.
4. **The Kanban dispatcher** — the unbypassable chokepoint. Before spawning any
   task, the dispatcher re-checks the task's creator (`created_by`) against its
   assignee. This catches tasks written straight to `kanban.db` or created
   before the policy tightened. Denied tasks stay `ready` and are parked
   (visible as `skipped_policy_denied` / a `policy_denied` event) until the
   policy changes. Tasks with no recorded creator (legacy/CLI) are exempt.

## Multiple gateways

Each profile [runs its own gateway process](../multi-profile-gateways.md), but
they all share one `~/.hermes` root — so every gateway reads the same
`groups.yaml` and the same `kanban.db`. The dispatcher check uses the task's
persisted creator, so enforcement is consistent no matter which gateway process
enqueues or dispatches a task.

## Scope & limitations

This is a **policy guardrail / confusion-reducer, not a security boundary.**
Every profile's gateway runs as the **same OS user on the same host**, so a
determined profile can bypass the policy via the terminal tool (`hermes -p
other`), by writing `kanban.db` directly, or by editing `groups.yaml` itself.
Treat it like the cross-profile write soft-guard: it prevents *accidental* and
*casual* cross-profile calls and makes intent explicit — it does not sandbox a
hostile profile. The design assumes the documented same-host shared-root model;
splitting profiles across different hosts would need a networked policy store
instead.
