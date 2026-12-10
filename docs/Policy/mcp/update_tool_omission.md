---
policy_id: mcp_update_tool_omission
category: mcp
topic: update_tool_omission
rules:
  - id: MCP-229
    severity: medium
    confidence: 0.4
    scope: tool
    fix_type: code
references: [LLM06]
---

# Policy Rationale: Update Tool Does Not State What Omitted Fields Do

**Policy ID:** `mcp_update_tool_omission`  
**File:** `mcp/update_tool_omission.yaml`  
**Rules:** MCP-229  
**Severities:** medium  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The arXiv paper 2611.41768, "Nothing Is Harder Than Nothing, Until You Write It Down: Absence Conventions in Stateful Tool Use", was read on 2026-12-09 as the abstract page and the arXiv HTML text (submitted 30 Nov 2026). **Not verified, and therefore not assumed:** that a model other than those tested behaves the same way; the paper's follow-up on one small model found that two structured interfaces fell short of its pre-registered threshold.

---

## What this policy covers

**MCP-229** reads Python MCP tools whose name starts with `update_`, `patch_` or `set_`.

---

## Rule-by-rule defense

### MCP-229 — Update Tool Does Not State What Omitted Fields Do (Severity: medium, Confidence: 0.4, Fix type: code)

**What we detect:** `tool_update_omission_unstated`. The tool has two or more optional parameters, counted from the signature: a default value, or an `Optional` or `None` annotation, with `self`, `ctx` and `Context` parameters left out. Neither the description nor the parameter list text uses a word from the pack's list (omit, left out, unchanged, not provided, retain, preserve, reset, clear, null means, if none and similar).

**Why it is flaggable.** The paper reports that "accuracy was 76.9% when omission kept the field unchanged and 3.8% when it reset the field to a default" when the tool description leaves the rule unstated, and that "defining the operations and adding a rule table raised accuracy under reversed rules by 39.8 percentage points without worked examples". The paper is cited for those figures and the setup, and nothing more.

**Real-world consequence:** a call the model meant as a partial update clears or resets stored fields.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — code:** the fix states the rule for omitted and null parameters in the description.

**Confidence 0.4:** the pack's explanation states these limits: Python tools; the word list is the pack's own choice and a word used for another purpose counts as a statement of the rule; tools with other names are not judged; the function body is not read, so the check cannot tell whether the tool keeps or clears an omitted field.

**Affected and fixed check, run on 2026-12-09:** Not applicable: the source is a measurement paper and has no vulnerable code or fixed release.

**Field check, run on 2026-12-09** (each scanned once, in the foreground, with a 2 minute cap, through a throwaway git copy of the new rules; not a random sample): `sooperset/mcp-atlassian` `29518e3` (its `update_issue` describes clearing a field with null): 0 hits. `modelcontextprotocol/python-sdk` `77001c9`, `PrefectHQ/fastmcp` `8202f04`: 0 hits. A scan of `oraios/serena` was stopped by the machine (out of memory) and is not counted. **0 hits: precision is not measured.**

---

## What this policy does not cover

- Tools named `edit_`, `modify_` or `upsert_`.
- TypeScript tools.
- Whether the body keeps or clears an omitted field.

---

## Recommendations beyond the fix

1. Add a three-row table (omitted, null, a value) to the description.
2. Test the tool with an omitted field and a null field.

---

## Sources

- arXiv 2611.41768, "Nothing Is Harder Than Nothing, Until You Write It Down: Absence Conventions in Stateful Tool Use" (submitted 30 Nov 2026). https://arxiv.org/abs/2611.41768 Retrieved 2026-12-09. Cited for the figures quoted above and the setup, and nothing more.
