---
policy_id: agent_config_http_hook_sandbox_allowlist
category: agent_config
topic: http_hook_sandbox_allowlist
rules:
  - id: AGCFG-029
    severity: medium
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: HTTP Guard Hook Is Not Reachable Through the Sandbox Network Allowlist

**Policy ID:** `agent_config_http_hook_sandbox_allowlist`  
**File:** `agent_config/http_hook_sandbox_allowlist.yaml`  
**Rules:** AGCFG-029  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The Claude Code hooks page (`https://code.claude.com/docs/en/hooks.md`, "HTTP hook fields" and "Block the action when a hook fails") and the changelog entries for 2.1.339 and 2.1.340 were read on 2026-12-11 as raw text. **Not verified, and therefore not assumed:** whether a hook host that is missing from the allowlist fails on a machine with no proxy; the changelog entry speaks of "behind a company proxy", and the hooks page states the allowlist requirement without that condition. The rule follows the hooks page. The changelog commit named in the research sheet was not opened.

---

## What this policy covers

**AGCFG-029** reads the `sandbox` block and the `hooks` block of one committed Claude Code settings file at a time.

---

## Rule-by-rule defense

### AGCFG-029 — HTTP Guard Hook Is Not Reachable Through the Sandbox Network Allowlist (Severity: medium, Confidence: 0.4, Fix type: config)

**What we detect:** `repo_settings_http_hook_outside_sandbox`, backed by `ProjectConfigFacts.HTTPHookOutsideSandboxAllowlist`. The file sets `sandbox.enabled` to true; a hook of type `http` sits under `PreToolUse` or `PermissionRequest`; its host is not `localhost` or a loopback address, its URL holds no variable, no entry of `sandbox.network.allowedDomains` in the same file names the host (an exact name, a `*.suffix` wildcard or `*`), and `onFailure` is not `block`.

**Why it is flaggable.** The hooks page states for the `url` field of an HTTP hook: "If the Bash sandbox is on, add the URL's host to `sandbox.network.allowedDomains`". It states for failures: "On most events, when a hook fails or times out, Claude Code still carries out the action. A policy hook with a wrong path or a crashing script then lets everything through." The changelog for 2.1.339 states: "Changed how HTTP hooks are sent behind a company proxy with the Bash sandbox on; list each hook's host in `sandbox.network.allowedDomains`". The pair of statements gives the mechanism: with the sandbox on, the host has to be listed, and a hook that fails to connect lets the action through unless `onFailure` is `block`.

**Real-world consequence:** A tool call that the guard hook was meant to review goes ahead with no review, and the one trace is a `hook failed` notice in the terminal transcript.

**Why severity is medium:** The result depends on the hook failing, and the failure condition (a proxy, a missing allowlist entry) is outside the file in some setups; the guard is a control that was configured, so the loss is the control, not a new capability.

**Fix type — config:** the fix is a change to the committed settings file.

**Confidence 0.4:** The allowlist and sandbox settings can come from another settings file or from managed settings, which the rule does not see, so it can fire on a reachable hook. It reads one file at a time, skips loopback hosts and variable URLs, does not read command or `mcp_tool` hooks, and reads two events.

**Affected and fixed check, run on 2026-12-11:** No fixed release exists to compare; the check is on configuration. Through the real CLI: the fixture `.claude/settings.json` (sandbox on, an http `PreToolUse` hook on `policy.example-corp.test`, no allowlist entry, no `onFailure`) fires once; the `safe/` copy (host listed, `onFailure` set to `block`) is silent. 12 unit cases cover `onFailure` values, an exact and a wildcard allowlist entry, `PermissionRequest`, the sandbox off or unnamed, a loopback host, a variable URL, a command hook and a non-guard event.

**Field check, run on 2026-12-11:** `anthropics/claude-code` (16 s) and `anthropics/claude-code-action` (10 s) from a local cache: 0 hits; neither defines an http hook. No precision is measured.

---

## What this policy does not cover

- Command and `mcp_tool` hooks.
- Events other than `PreToolUse` and `PermissionRequest`.
- An allowlist held in another settings file or in managed settings.
- Whether a proxy is in use.

---

## Recommendations beyond the fix

1. Set `"onFailure": "block"` on each hook that enforces policy.
2. Test the hook by pointing it at an unreachable host and confirming the call is stopped.

---

## Sources

- Claude Code hooks, "HTTP hook fields" and "Block the action when a hook fails". https://code.claude.com/docs/en/hooks.md Retrieved 2026-12-11. Cited for the two quoted statements.
- Claude Code changelog, versions 2.1.339 and 2.1.340. https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md Retrieved 2026-12-11. Cited for the allowlist instruction.
