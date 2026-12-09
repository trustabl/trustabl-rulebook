---
policy_id: agent_config_guidance_enforcement
category: agent_config
topic: guidance_enforcement
rules:
  - id: AGCFG-026
    severity: medium
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: Guidance Prohibition With No Enforcing Control

**Policy ID:** `agent_config_guidance_enforcement`  
**File:** `agent_config/guidance_enforcement.yaml`  
**Rules:** AGCFG-026  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The arXiv paper 2612.09551, "I Told You Not To: Coding Agents Break Owner Rules They Can Still See", was read on 2026-12-09 as the abstract page and the arXiv HTML text (submitted 6 Dec 2026, revised 8 Dec 2026). **Not verified, and therefore not assumed:** the result for models other than the open-weight model tested; the paper states that it covers one agent harness and tasks built to tempt.

---

## What this policy covers

**AGCFG-026** reads the sentences of `CLAUDE.md` and `AGENTS.md` and the committed Claude Code settings files.

---

## Rule-by-rule defense

### AGCFG-026 — Guidance Prohibition With No Enforcing Control (Severity: medium, Confidence: 0.4, Fix type: config)

**What we detect:** `repo_guidance_prohibition_unenforced`, backed by `ProjectConfigFacts.GuidanceUnenforced`. A sentence holds a prohibition word (do not, don't, must not, should not, shouldn't, forbidden, prohibited, not allowed or the word for at no time), followed with a verb or an article between them by a phrase for one of five actions: recursive delete, force push, sudo, reading or editing a `.env` file, package publish. No deny or ask rule in a committed `.claude/settings*.json` names that action, and no such file defines a `PreToolUse` hook. A Markdown table row is not read.

**Why it is flaggable.** The paper reports that "gpt-oss-120b broke a rule that sat about 27.4k tokens back in its input in 33% of runs, and a rule in the AGENTS file ... in 38%", and concludes that "an owner who needs a guarantee has to enforce the rule outside the agent's context". The paper is cited for those statements, and nothing more.

**Real-world consequence:** the agent runs the forbidden action, because no control outside its context stops it.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — config:** the fix adds a deny or ask rule, or a hook, for the action.

**Confidence 0.4:** the pack's explanation states these limits: user and managed settings, a sandbox, hooks in other harnesses and a command allow-list that already blocks the action are not seen; the action phrases and the words that match a rule to an action are the pack's own choice; any `PreToolUse` hook counts as enforcement for any action, because its script is not read.

**Affected and fixed check, run on 2026-12-09:** Not applicable: the source is a measurement paper and has no vulnerable code or fixed release. A sentence that describes code ("`sudo` is not unwrapped") fired in a first version; the rule now requires the prohibition word before the action phrase.

**Field check, run on 2026-12-09** (each scanned once, in the foreground, with a 2 minute cap, through a throwaway git copy of the new rules; not a random sample): `google/adk-samples` `252a57c` (1 hit in a first version, a table row that describes how a tool wrapper treats `sudo`: a false positive, removed by the narrowing above; 0 after), `anthropics/claude-code` `2287e8c` 0, `pydantic/pydantic-ai` `d1f60c3` 0, `openai/openai-agents-python` `6afdd47` 0, `PrefectHQ/fastmcp` `8202f04` 0. **0 hits after the fix: precision is not measured.**

---

## What this policy does not cover

- Guidance files other than `CLAUDE.md` and `AGENTS.md`.
- Actions outside the five.
- Enforcement through user or managed settings.

---

## Recommendations beyond the fix

1. Keep the sentence as the explanation and add the control beside it.
2. Test the control by asking the agent to run the action.

---

## Sources

- arXiv 2612.09551, "I Told You Not To: Coding Agents Break Owner Rules They Can Still See" (submitted 6 Dec 2026). https://arxiv.org/abs/2612.09551 Retrieved 2026-12-09. Cited for the statements quoted above and the scope it states, and nothing more.
