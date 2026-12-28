---
policy_id: claude_sdk_sandbox_settings
category: claude_sdk
topic: sandbox_settings
rules:
  - id: CSDK-210
    severity: high
    confidence: 0.6
    scope: repo
    fix_type: code
references: [LLM06]
---

# Policy Rationale: Claude Agent SDK Sandbox Settings

**Policy ID:** `claude_sdk_sandbox_settings`  
**File:** `claude_sdk/sandbox_settings.yaml`  
**Rules:** CSDK-210  
**Severities:** high  
**Fix types:** code  
**References:** LLM06 (Excessive Agency)

> **Verification status.** Read on 2026-12-22 from `anthropics/claude-agent-sdk-python`:
> `_internal/transport/subprocess_cli.py` at tag `v0.2.190`, where `_build_settings_value`
> assigns `settings_obj["sandbox"] = self._options.sandbox`, and at tag `v0.2.191`, where it
> calls `_merge_sandbox_settings`. The fix is commit `8411d8e` (pull request 1500), read on
> 2026-12-16. **Not verified:** a run of either release, and a changelog entry for 0.2.191.

---

## What this policy covers

A Python application configures the Claude Agent SDK with `ClaudeAgentOptions`. It can pass a
`settings` value, inline JSON or a file path, and a `sandbox` option. This policy has one rule
for the releases where the second replaces part of the first.

---

## Rule-by-rule defense

### CSDK-210 — SDK sandbox option replaces the sandbox deny rules in settings (Severity: high, Confidence: 0.6, Fix type: code)

**What we detect:** a `ClaudeAgentOptions(...)` call that passes `sandbox=` (not `None`) and a
`settings=` string literal, where the settings `sandbox` object holds `filesystem.denyRead`,
`filesystem.denyWrite`, `credentials` or `network.deniedDomains`, and `claude-agent-sdk`
resolves below 0.2.191 (`repo_claude_agent_options_settings_sandbox_dropped`).

**Why it is flaggable.** On those releases the SDK builds the value it sends to Claude Code by
assigning the option over the parsed settings `sandbox` key. The author's deny rules are not
sent and nothing warns.

**Real-world consequence:** a file or domain the author blocked in settings is reachable from
sandboxed commands.

**Why severity is high:** a security restriction that the source states is not applied.

**Fix type — code:** upgrade to 0.2.191 or later, or move the rules into the `sandbox` option.

**Confidence 0.6:** a variable, `json.dumps`, f-string or unpacked value is not read. A
variable `sandbox=` may be `None` at run time. The two blocks are not compared, so an option
that repeats the deny entries is reported. A file path is resolved against the calling file's
folder and those above it, while the SDK resolves it against `cwd`. A version range with no
lockfile is not judged, and the deployed version is not seen.

**Affected and fixed.** Fires with a uv lockfile at 0.2.190 and stays silent on the same code
at 0.2.191. No cached corpus repo sets both options, so there is no real-code true positive.

---

## What this policy does not cover

- TypeScript SDK options.
- `extra_args["settings"]`, which on fixed releases feeds the merge and is not part of this bug.
- Sandbox rules in `.claude/settings.json` that reach the CLI through setting sources.

---

## Recommendations beyond the fix

```python
ClaudeAgentOptions(sandbox={"enabled": True, "filesystem": {"denyRead": ["~/.ssh"]}})
```

1. Keep the whole sandbox block in one place.
2. Pin `claude-agent-sdk>=0.2.191` and commit the lockfile.

---

## Sources

- `github.com/anthropics/claude-agent-sdk-python`, commit
  `8411d8eae17fd9531805be343123692d11f23b56`, and `subprocess_cli.py` at tags `v0.2.190` and
  `v0.2.191`. Retrieved 2026-12-22.
