---
policy_id: agent_server_allowlist_helper
category: agent_server
topic: allowlist_helper
rules:
  - id: AGSRV-003
    severity: medium
    confidence: 0.5
    scope: repo
    fix_type: code
references: [LLM06]
---

# Policy Rationale: Allowlist Helper That Returns When the Identifier Is Missing

**Policy ID:** `agent_server_allowlist_helper`  
**File:** `agent_server/allowlist_helper.yaml`  
**Rules:** AGSRV-003  
**Severities:** medium  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** GitHub advisory GHSA-5xhm-p3jx-2fmc was read on 2026-12-07 through the GitHub advisory API (raw JSON text); its record shows CVE-2026-137187, published 2026-12-01, affected `@zereight/mcp-gitlab` 2.2.5 through 2.3.6, patched in 2.3.7. The source of `tools/gitlab-api-request.ts` was read at tags `v2.3.6` and `v2.3.7` from a clone made on 2026-12-07. **Not verified, and therefore not assumed:** whether a skip in another repository is intended; the advisory states that it was found by static analysis and not tested against a live GitLab instance.

---

## What this policy covers

**AGSRV-003** reads Python and TypeScript or JavaScript functions named like `assert*Allow*`, `check*Allow*` or `is*Allowed*`. It flags an `if` that tests an identifier against `None`, `undefined` or `null` and ends in one return that lets the call pass, when the function later tests the same identifier for membership. The pack loads for each scan, because the helper sits in code that need not register a tool the engine can discover.

---

## Rule-by-rule defense

### AGSRV-003 — Allowlist helper returns without denying when the identifier is missing (Severity: medium, Confidence: 0.5, Fix type: code)

**What we detect:** `repo_allowlist_helper_skips_missing_id`, backed by an `MCPCodeFact` of kind `allowlist_skips_missing_id`. The missing-value test is an explicit comparison, alone or as one operand of an or. A return counts when it is bare, `None` or `undefined` in an assert or check helper, or `True` in any helper. The membership test is an `in` comparison, a call to `includes`, `has`, `indexOf`, `some`, `find`, `contains`, `startsWith` or `endsWith`, or a call to a function whose name contains `allow` or `permit`, with the identifier among the arguments.

**Why it is flaggable.** The advisory states that `assertProjectAllowlist` "calls readProjectIdFromApiRelativePath(relativePath) to extract a project ID from the request path" and that when the extraction returns undefined "the function returns immediately with no check performed at all", so that any path the helper does not recognize as project-scoped bypasses the allowlist. It suggests to "fail closed (deny) when a project ID cannot be extracted from a path". At `v2.3.7` the same branch throws. The advisory is cited for those statements and nothing more.

**Real-world consequence:** a request the parser does not recognize reaches resources outside the allowlist.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — code:** the fix denies when the identifier cannot be extracted, and lists public routes by name before the helper runs.

**Confidence 0.5:** the pack's explanation states these limits: one function at a time; the name must match the three shapes; a falsy test such as `not x` is not read; a membership test made by a callee that receives a value derived from the identifier is not followed; a skip that is intended is not distinguished from a bypass. Files under test paths are not judged.

**Affected and fixed check, run on 2026-12-07** with the engine on the cloned repository: `zereight/gitlab-mcp` at `v2.3.6` fires once (`tools/gitlab-api-request.ts`, line 195); at `v2.3.7` and at `v2.3.9` it does not fire. The helper `assertRedirectedApiPathAllowed`, which returns on a missing path in both versions and passes a derived value to another helper, is silent in both.

**Field check, run on 2026-12-07** (the engine over cloned public repositories, each scanned once with a 120 second cap; not a random sample): the nine repositories listed in the MCP-228 document. 0 hits. **0 hits: precision is not measured.**

---

## What this policy does not cover

- Helpers with other names, and checks written as `not x`.
- A membership test in another function that receives a value derived from the identifier.
- Languages other than Python and TypeScript or JavaScript.

---

## Recommendations beyond the fix

1. Add a test that calls the helper with a path it cannot parse and expects a denial.
2. Name routes that are meant to be public in one list and refuse everything else.

---

## Sources

- GitHub advisory GHSA-5xhm-p3jx-2fmc, "@zereight/mcp-gitlab gitlab_api_request: Project allowlist is silently skipped for any GitLab API path that has no parseable project ID" (CVE-2026-137187, published 2026-12-01). https://github.com/advisories/GHSA-5xhm-p3jx-2fmc Retrieved 2026-12-07. Cited for the statements quoted above and the affected and patched versions, and nothing more.
- `zereight/gitlab-mcp`, `tools/gitlab-api-request.ts` at tags `v2.3.6` and `v2.3.7`. https://github.com/zereight/gitlab-mcp Retrieved 2026-12-07. Cited for the shape of the affected and fixed code, and nothing more.
