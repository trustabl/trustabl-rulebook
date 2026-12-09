---
policy_id: claude_skill_charset
category: claude_skill
topic: skill_charset
rules:
  - id: CSKILL-096
    severity: medium
    confidence: 0.4
    scope: skill
    fix_type: code
references: [LLM01]
---

# Policy Rationale: Skill File Not Valid UTF-8 or Read With a Lossy Decode

**Policy ID:** `claude_skill_charset`  
**File:** `claude_skill/skill_charset.yaml`  
**Rules:** CSKILL-096  
**Severities:** medium  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM01 (Prompt Injection)

> **Verification status.** The arXiv paper 2612.10582, "What You Scan Is Not What You Consume: Charset-Induced Smuggling in LLM Application Pipelines (Extended Version)", was read on 2026-12-09 as the abstract page and the text of its PDF (submitted 7 Dec 2026; no HTML version exists). **Not verified, and therefore not assumed:** the attack success rates; whether a file in a legacy charset in a skill is hostile.

---

## What this policy covers

**CSKILL-096** reads `SKILL.md` and the bundled text files of a skill.

---

## Rule-by-rule defense

### CSKILL-096 — Skill File Not Valid UTF-8 or Read With a Lossy Decode (Severity: medium, Confidence: 0.4, Fix type: code)

**What we detect:** `skill_file_charset_hazard`, backed by `SkillDef.CharsetHazard` and `BundledFile.CharsetHazard`. A file is flagged when it is not valid UTF-8, or when one line names a charset other than UTF-8 (gbk, gb2312, gb18030, big5, shift_jis, euc-jp, euc-kr, cp9xx, utf-16, utf-32) and an `errors=` policy of `ignore` or `replace`. A file with a NUL byte in its first 8 KiB, a file with a binary extension and a file under a test path are not read; a read that stopped at the size cap drops up to three trailing bytes before the test.

**Why it is flaggable.** The paper describes a skill whose `SKILL.md` "instructs the agent to decode the payload as GBK with the ignore error-handling option", and reports that the skill scanners it examined "process textual files exclusively as UTF-8". The scanner and the agent then read different text from the same bytes. The paper is cited for those statements, and nothing more.

**Real-world consequence:** an instruction that a scanner could not read reaches the agent.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — code:** the fix saves the file as UTF-8 and decodes with the strict policy.

**Confidence 0.4:** the pack's explanation states these limits: a `SKILL.md` whose front matter does not parse is not discovered; UTF-16 text with ASCII content is valid UTF-8 and passes the first test; a file saved by accident in Latin-1 is flagged and cannot be told from a planted one; the charset names and the two policies are the pack's own choice.

**Affected and fixed check, run on 2026-12-09:** Not applicable: the source is a measurement paper and has no vulnerable code or fixed release. The paper's own shape (`encoding="gbk", errors="ignore"` in a `SKILL.md`) fires in the corpus fixture; the same line with `utf-8` and a Latin-1 text asset behave as described in the unit tests.

**Field check, run on 2026-12-09** (each scanned once, in the foreground, with a 2 minute cap, through a throwaway git copy of the new rules; not a random sample): `google/adk-samples` `252a57c` (28 skills), `PrefectHQ/fastmcp` `8202f04` (15), `yaalalabs/agent-kernel` `7c7e61e` (26), `zenml-io/kitaru` `3b789f1` (14): 0 hits. **0 hits: precision is not measured.**

---

## What this policy does not cover

- Charsets and error policies outside the lists.
- UTF-16 with ASCII content.
- A SKILL.md that is not discovered.

---

## Recommendations beyond the fix

1. Convert legacy files to UTF-8 in the repository.
2. Decode with the strict policy in bundled scripts.

---

## Sources

- arXiv 2612.10582, "What You Scan Is Not What You Consume: Charset-Induced Smuggling in LLM Application Pipelines (Extended Version)" (submitted 7 Dec 2026). https://arxiv.org/abs/2612.10582 Retrieved 2026-12-09. Cited for the statements quoted above, and nothing more.
