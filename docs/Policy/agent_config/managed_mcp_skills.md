---
policy_id: agent_config_managed_mcp_skills
category: agent_config
topic: managed_mcp_skills
rules:
  - id: AGCFG-032
    severity: medium
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM06, LLM03]
---

# Policy Rationale: Managed Settings Turn on Skills Served by MCP Servers With No Ask or Deny Rule

**Policy ID:** `agent_config_managed_mcp_skills`  
**File:** `agent_config/managed_mcp_skills.yaml`  
**Rules:** AGCFG-032  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency), LLM03 (Supply Chain)

> **Verification status.** The Claude Code pages "MCP" (section "Use skills from MCP servers") and "Settings reference" (`disableDirectMcpSkills`) were read as raw text on 2026-12-15, and the Claude Code changelog for 2.1.347. They say MCP skills are in public beta and need Claude Code 2.1.331 or later; that the key is managed-scope and its default is unset; that `false` turns the skills on for Team and Enterprise plans and on cloud providers (2.1.347 or later), and "is the same as unset" on other plans; and that a `Skill(mcp__<server>__*)` or `Skill(<server>:<skill>)` rule in `ask` or `deny` governs them. **Not verified, and therefore not assumed:** the behavior on a managed device where the file is delivered by MDM or the registry (not in a repo), and how `strictPluginOnlyCustomization` interacts with a covering rule. The key was not found on the general settings page; it is documented on the settings reference.

---

## What this policy covers

**AGCFG-032** reads a committed `managed-settings.json` (any folder) for `disableDirectMcpSkills` and the `ask` and `deny` lists of `permissions`.

---

## Rule-by-rule defense

### AGCFG-032 — Managed Settings Enable Skills From MCP Servers and No Ask or Deny Rule Covers Them (Severity: medium, Confidence: 0.4, Fix type: config)

**What we detect:** `repo_managed_mcp_skills_without_rule`, backed by `ProjectConfigFacts.ManagedMCPSkillsNoRule`. The file sets `disableDirectMcpSkills` to the boolean `false`, and its `ask` and `deny` lists hold none of `Skill`, `Skill(*)`, `Skill(mcp__...)`, `Skill(<server>:<skill>)`, and (in `deny`) `mcp__<server>`. The default is unset, so an absent key and `true` are silent.

**Why it is flaggable.** The settings reference says `false` allows these skills on Team and Enterprise plans and on cloud providers, where unset leaves them off, and adds that Anthropic does not scan them and that `false` suits trusted servers. A skill from a server the administrator did not review can carry instructions the model follows. The page documents ask and deny rules for exactly these skills, so a managed file that enables the feature and states no rule has made the choice for each server its members add.

**Real-world consequence:** Skills from any MCP server a member connects load into sessions with no prompt, on plans where the default was off.

**Why severity is medium:** The change is an administrator's deliberate opt-in, the skills run under the user's existing permissions, and an ask rule is a one-line fix.

**Fix type — config:** add `Skill(mcp__*)` to `ask`, or deny named servers.

**Confidence 0.4:** One covering rule for one server silences the rule, since the servers members add are not known. Managed settings delivered through MDM, the registry or the server-managed channel are not in the repo and are not seen. On Pro, Max and Ultra plans `false` equals unset, so the file may change nothing for those users.

**Affected and fixed check, run on 2026-12-15:** the fixture `managed-settings.json` (`false` with an allow rule) fires; the `safe/` copy with `ask: ["Skill(mcp__*)"]` is silent. 14 unit cases cover no rules, an allow rule, an unrelated deny, ask and deny forms for a server, one skill, a whole server and all skills, `true`, unset, the string `"false"`, comments, and a project settings.json (not managed).

**Field check, run on 2026-12-15:** `anthropics/claude-code` holds one managed-settings example (`examples/mdm/managed-settings.json`, which does not set the key): 0 hits. No precision is measured.

---

## What this policy does not cover

- Managed settings outside the repo.
- Which servers a developer connects.
- Allow rules, which approve and do not govern.
- The connector switch ("Skills over MCP") in organization settings.

---

## Recommendations beyond the fix

1. Keep an `ask` rule for MCP skills in the managed file and add `allow` rules in user settings for servers that were reviewed.
2. Set `disableClaudeAiConnectors` as well when connectors are not approved.

---

## Sources

- Claude Code docs, MCP, "Use skills from MCP servers". https://code.claude.com/docs/en/mcp Retrieved 2026-12-15.
- Claude Code docs, settings reference, `disableDirectMcpSkills`. https://code.claude.com/docs/en/settings-reference Retrieved 2026-12-15.
- Claude Code CHANGELOG, 2.1.347. https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md Retrieved 2026-12-15.
