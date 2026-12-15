---
policy_id: agent_config_hook_script_missing
category: agent_config
topic: hook_script_missing
rules:
  - id: AGCFG-031
    severity: high
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: Guard Hook That Names a Script Missing From the Repo, or a Codex Matcher With a Comma

**Policy ID:** `agent_config_hook_script_missing`  
**File:** `agent_config/hook_script_missing.yaml`  
**Rules:** AGCFG-031  
**Severities:** high  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The Claude Code hooks page (`https://code.claude.com/docs/en/hooks.md`) and the Codex hooks page (`https://developers.openai.com/codex/hooks`, "Matcher patterns") were read on 2026-12-14 as raw text. **Not verified, and therefore not assumed:** what Codex does when a hook command cannot start; the Codex page does not state it. The Codex script check rests on the hook having nothing to run, not on a documented fail-open.

---

## What this policy covers

**AGCFG-031** reads `PreToolUse` and `PermissionRequest` command hooks in committed Claude Code settings files and in `.codex/hooks.json`, and the matcher of each Codex hook.

---

## Rule-by-rule defense

### AGCFG-031 — Guard Hook Runs a Script That Is Not in the Repo, or a Codex Matcher Lists Tools With a Comma (Severity: high, Confidence: 0.4, Fix type: config)

**What we detect:** `repo_hook_script_missing_or_matcher_comma`, backed by `ProjectConfigFacts.HookScriptBroken`.

*Missing script.* A command hook (shell form or exec form with `args`) names a repo-relative script: a `${CLAUDE_PROJECT_DIR}` or `$PWD` path, `./`, or a path with a directory part, run directly or as the first file argument of node, bun, python, bash, sh, zsh, ruby, perl or php. The Codex form `$(git rev-parse --show-toplevel)/path` is read. The file is checked against the scanned tree under the folder that holds `.claude` or `.codex`, and under the repo root. The Claude Code check is skipped when `onFailure` is `block` or the hook is `async`. The finding is dropped when a `.gitignore` in the tree ignores the path, when the path sits below `dist`, `build`, `out`, `node_modules`, `target`, `bin` or a similar build folder, or when a `package.json`, Makefile, shell script, Dockerfile, workflow, compose file or devcontainer file names the path on a line that writes, copies, downloads or builds a file.

*Codex matcher.* The matcher of a hook on an event that applies it (PermissionRequest, PostToolUse, PostCompact, PreCompact, PreToolUse, SessionEnd, SessionStart, SubagentStart, SubagentStop) holds a comma outside a character class and outside a `{n,m}` repeat.

**Why it is flaggable.** Claude Code: the hooks page lists "Can't start: a command hook fails to start, for example because the script or executable doesn't exist" as a failure, says a policy hook with a wrong path or a crashing script lets all calls through, and says "Without `onFailure` set, the same missing script is a non-blocking error and `ls` runs." Codex: "The matcher field is a regex string that filters when hooks fire", with examples such as `Edit|Write` and `mcp__filesystem__.*`. In a regular expression a comma is a literal character, so `Edit,Write` matches a tool whose name holds that text, and no tool does. The Claude Code page says a comma list is valid in Claude Code, so a Claude Code matcher is not read.

**Real-world consequence:** The guard the repo ships does nothing. A developer who opens the repo sees a policy hook in the settings and has no sign that it does not run, apart from a `hook failed` notice on Claude Code.

**Why severity is high:** The hook is present and trusted, and each call it was meant to review goes unreviewed; the cause is deterministic from the repo tree.

**Fix type — config:** commit the script or correct the path; set `onFailure` to `block`; separate Codex tool names with `|`.

**Confidence 0.4:** The script check is one file test against the scanned tree. A script that a setup step creates in a way the scan cannot read, or that a developer installs by hand, can still be reported. A bare program name is looked up on PATH and is not judged. A path with a variable other than the project directory is not judged. Codex hooks defined in `config.toml` are not read.

**Affected and fixed check, run on 2026-12-14:** No code release to compare; the check is on configuration. Through the real CLI: the corpus fixture (a guard hook whose script is absent, and a Codex `Edit,Write` matcher with an absent script) fires once; the `safe/` copy (`onFailure` block, a present script, `Edit|Write`) is silent. 18 Claude Code cases and 8 Codex cases cover present and absent scripts, interpreters, exec form, ignored paths, build folders, a setup line that writes the script, a docs mention that does not, a path that leaves the repo, other variables, a bare program, non-guard events, quantifier and class commas, and an event with no matcher support. The existing `codex-hooks-fixture` corpus names a script it did not ship; the new rule reported it, so a placeholder script was added to that fixture and its other findings are unchanged.

**Field check, run on 2026-12-14:** `anthropics/claude-code` (7 s) and `anthropics/claude-code-action` (3 s) from a local cache: 0 hits. `langchain-ai/deepagents` ran past two minutes and was skipped. No precision is measured.

---

## What this policy does not cover

- Scripts that a plugin, a skill or a user settings file runs.
- Hooks defined in Codex `config.toml`.
- Whether a script that exists does the right thing, or handles its own errors.
- An interpreter or program that is not installed.

---

## Recommendations beyond the fix

1. Run the hook once in a clean checkout, with the script removed, and confirm the call is refused.
2. Keep a hook that must work in the repo, not in a developer's home folder.

---

## Sources

- Claude Code hooks, "Block the action when a hook fails" and "Matcher patterns". https://code.claude.com/docs/en/hooks.md Retrieved 2026-12-14.
- Codex hooks, "Matcher patterns". https://developers.openai.com/codex/hooks Retrieved 2026-12-14.
- Xiao, arXiv 2612.16477, abstract page, submitted 10 December 2026. https://arxiv.org/abs/2612.16477 Cited for the comma-matcher and missing-script findings; per-mode counts were not checked.
