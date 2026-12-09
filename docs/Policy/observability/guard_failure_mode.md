---
policy_id: observability_guard_failure_mode
category: observability
topic: guard_failure_mode
rules:
  - id: OBS-017
    severity: medium
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM02]
---

# Policy Rationale: OpenLIT Guards That Let a Call Through When They Fail

**Policy ID:** `observability_guard_failure_mode`  
**File:** `observability/guard_failure_mode.yaml`  
**Rules:** OBS-017  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM02 (Sensitive Information Disclosure)

> **Verification status.** OpenLIT pull request #2084 (merged 2026-12-04, merge commit `340f2391`) and the files `docs/latest/sdk/features/guardrails.mdx`, `sdk/python/src/openlit/guard/_pipeline.py` and `sdk/typescript/src/guard/pipeline.ts` at that commit were read on 2026-12-07 as raw text. **Not verified, and therefore not assumed:** which inputs make a given guard raise; whether a deployment that sets the default has decided to accept the pass-through. The pull request changes documentation, so there is no affected and fixed pair of code to compare.

---

## What this policy covers

**OBS-017** reads Python and TypeScript calls to `openlit.init` (or `init` imported from `openlit`) whose `guards` list is written in the call and holds a `PII`, `PromptInjection`, `SensitiveTopic`, `TopicRestriction`, `Moderation`, `Schema` or `Custom` guard with a string-literal `action` of `"redact"` or `"warn"`, and where `guard_fail_open` (`guardFailOpen`) is absent or the literal `True` (`true`).

---

## Rule-by-rule defense

### OBS-017 — OpenLIT redact or warn guard lets the call through when the guard errors (Severity: medium, Confidence: 0.4, Fix type: config)

**What we detect:** `repo_openlit_guard_fails_open`, backed by an `MCPCodeFact` of kind `openlit_guard_fails_open`, placed on the `init` call. A guard with no `action` argument, a list or flag held in a variable, a splat and a spread are not judged.

**Why it is flaggable.** The documentation added by the pull request states that `guard_fail_open` "defaults to `True`" and that with `True` "a `redact` or `warn` guard that errors lets the call through unchanged", while "a `deny` guard that errors fails closed". The pipeline source at that commit shows the same: on an exception in a guard that is not a deny guard it logs "fail-open -> allow" and treats the result as allow. The documentation and the source are cited for those statements and nothing more. The documented example itself uses `PII(action="redact")` with `guard_fail_open=True`, so the rule flags the documented form.

**Real-world consequence:** when a redact guard errors, the original text goes to the model and into the trace.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — config:** the fix sets the flag to false, or gives the guard that must hold the action `deny`.

**Confidence 0.4:** the pack's explanation states these limits: the call and its guard list must be written in place; a guard's default action is not read; whether the guard can error on the app's data is not known; a deliberate pass-through is not distinguished.

**Check on the documented example, run on 2026-12-07:** the corpus fixture holds the documentation's `openlit.init(guards=[openlit.PII(action="redact")], guard_fail_open=True)` form (fires) beside the same call with `guard_fail_open=False` (silent).

**Field check, run on 2026-12-07** (the engine over `openlit/openlit` `94dbfd1` and the nine repositories listed in the MCP-228 document, each scanned once with a 120 second cap): 0 hits. The OpenLIT tree builds `Pipeline(guards=[...])` objects in its tests; those are not `init` calls and are silent. No public repository that calls `openlit.init` with guards was found, so **precision is not measured.**

---

## What this policy does not cover

- Guards with no `action` argument, although some guards default to `redact` or `warn`.
- `Pipeline` objects used directly.
- Configuration held in variables or in files other than the call.

---

## Recommendations beyond the fix

1. Decide per guard whether a failure should block the call, and record the decision beside the `init` call.
2. Test the app with a guard that raises, to see what reaches the model and the trace.

---

## Sources

- OpenLIT pull request #2084, "docs: explain guard_fail_open and fail-closed deny guards" (merged 2026-12-04, commit `340f2391a996d1849e86462b7d55c6c977353d56`). https://github.com/openlit/openlit/pull/2084 Retrieved 2026-12-07. Cited for the documentation text quoted above, and nothing more.
- `openlit/openlit`, `sdk/python/src/openlit/guard/_pipeline.py` and `sdk/typescript/src/guard/pipeline.ts` at commit `340f2391`. https://github.com/openlit/openlit Retrieved 2026-12-07. Cited for the fail-open handling of guards that are not deny guards, and nothing more.
