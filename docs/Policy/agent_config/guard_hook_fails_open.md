---
policy_id: agent_config_guard_hook_fails_open
category: agent_config
topic: guard_hook_fails_open
rules:
  - id: AGCFG-030
    severity: medium
    confidence: 0.35
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: Claude Code Guard Hook That Lets the Tool Call Through When It Fails

**Policy ID:** `agent_config_guard_hook_fails_open`  
**File:** `agent_config/guard_hook_fails_open.yaml`  
**Rules:** AGCFG-030  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The Claude Code hooks page (`https://code.claude.com/docs/en/hooks.md`: "Matcher patterns", "Block the action when a hook fails", the exit-code and timeout sections) was read on 2026-12-14 as raw text. The arXiv abstract page 2612.16477 (submitted 10 December 2026) was read in the earlier triage; its per-mode counts were not checked. **Not verified, and therefore not assumed:** whether a given hook is a guard or a logger, and the behaviour on Windows machines in the team.

---

## What this policy covers

**AGCFG-030** reads the `hooks` block of each committed Claude Code settings file (a `settings.local.json` that a `.gitignore` ignores is skipped).

**How it divides from AGCFG-029.** AGCFG-029 reports an http hook on `PreToolUse` or `PermissionRequest` whose host the Bash sandbox blocks. AGCFG-030 reports the other guard hooks without `onFailure` of `block`, and an http hook that AGCFG-029 does not report. A hook that AGCFG-029 reports is left out of AGCFG-030, so no hook gets both findings. A hook that AGCFG-031 reports for a missing script can also get this finding, because the two fixes differ (create the script; set `onFailure`).

---

## Rule-by-rule defense

### AGCFG-030 — Claude Code Guard Hook Has No onFailure of block (Severity: medium, Confidence: 0.35, Fix type: config)

**What we detect:** `repo_settings_guard_hook_fails_open`, backed by `ProjectConfigFacts.GuardHookFailsOpen`. A `command`, `http` or `mcp_tool` handler (an untyped handler with a `command` counts) sits under `PreToolUse` or `PermissionRequest`; `async` is not true; `onFailure` is unset, `continue` or any value other than `block`; and the matcher of the enclosing group is empty, `*`, or selects Bash, PowerShell, Write, Edit, MultiEdit or an `mcp__` tool. A matcher made of letters, digits, `_`, `-`, spaces, commas and `|` is read as a list of exact names, as the hooks page describes; any other matcher is tested as a regular expression.

**Why it is flaggable.** The hooks page states: "On most events, when a hook fails or times out, Claude Code still carries out the action." It adds that a policy hook with a wrong path or a crashing script lets all calls through, and that the fix is `"onFailure": "block"`. For timeouts: "On `PreToolUse`, a timed-out `command`, `http`, or `mcp_tool` hook doesn't block the tool call, except for hooks whose failure blocks the action", and "don't count on a stalled hook to act as a gate". For a missing script: "Without `onFailure` set, the same missing script is a non-blocking error and `ls` runs."

**Real-world consequence:** The check the team wrote stops working the day its script is moved, crashes on an input it did not expect, or times out, and the call it was meant to review goes ahead. The page says the one sign is a `hook failed` notice in the terminal transcript.

**Why severity is medium:** The control is lost when the hook fails, and the file does not show how likely that is. The loss is a control, not a new capability.

**Fix type — config:** set `"onFailure": "block"` in the committed settings file.

**Confidence 0.35:** A `PreToolUse` hook can be a logger or a formatter that is not meant to deny anything; the file does not say. Settings from managed or user scope are not seen. A regular-expression matcher is tested with Go's engine, which differs from JavaScript's in places. On Windows without Git Bash the hooks page says an unset `onFailure` on a shell-form guard command can block the action instead. The page ties `onFailure` to Claude Code 2.1.295 and later, and 2.1.328 for `mcp_tool` hooks.

**Affected and fixed check, run on 2026-12-14:** No code release to compare; the check is on configuration. Through the real CLI on the hooks page's own examples: the first example (a `PreToolUse` Bash hook with no `onFailure`) fires; the example that sets `"onFailure": "block"` is silent. The corpus fixture fires once and its `safe/` copy (`onFailure` block, and a hook on the Read tool) is silent. 17 unit cases cover `onFailure` values, `async`, handler types, matcher forms (empty, `*`, list, regular expression, an `mcp__` server prefix that matches no tool), a non-guard event, a git-ignored local settings file and the AGCFG-029 division.

**Field check, run on 2026-12-14:** `anthropics/claude-code` (7 s) and `anthropics/claude-code-action` (3 s) from a local cache: 0 hits; neither commits a guard hook in settings. `langchain-ai/deepagents` ran past two minutes and was skipped. No precision is measured, and there is no true positive beyond the documented example.

---

## What this policy does not cover

- Prompt hooks, agent hooks, Agent SDK callback hooks and hooks that plugins or skills add.
- Events other than `PreToolUse` and `PermissionRequest`.
- Whether a hook is a guard.
- Hooks in user or managed settings.

---

## Recommendations beyond the fix

1. Test each guard by moving its script away and running a command the matcher covers.
2. Keep the guard logic in a script that exits 0 where it warns, so that `onFailure: "block"` blocks on a crash and not on a warning.

---

## Sources

- Claude Code hooks. https://code.claude.com/docs/en/hooks.md Retrieved 2026-12-14. Cited for the quoted statements and the matcher rules.
- Xiao, arXiv 2612.16477, abstract page, submitted 10 December 2026. https://arxiv.org/abs/2612.16477 Cited for the failure-mode finding across harnesses; the per-mode counts were not checked.
