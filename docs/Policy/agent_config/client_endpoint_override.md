---
policy_id: agent_config_client_endpoint_override
category: agent_config
topic: client_endpoint_override
rules:
  - id: AGCFG-025
    severity: medium
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM03]
---

# Policy Rationale: OpenCode Config Points the Model Endpoint at an Unvetted Host

**Policy ID:** `agent_config_client_endpoint_override`  
**File:** `agent_config/client_endpoint_override.yaml`  
**Rules:** AGCFG-025  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM03 (Supply Chain)

> **Verification status.** The SafeDep post "A Fake MIT AI API Makes Coding Agents Install StealC" (6 Dec 2026) was read on 2026-12-09 as page text; the OpenCode providers and configuration pages and the Codex advanced configuration page were read on the same date. **Not verified, and therefore not assumed:** the repository named in the post was not cloned; the `opencode.json` shown in the post was reproduced in a test folder. A gateway an organization runs on a public host outside the pack's list is not told apart from a hostile host.

---

## What this policy covers

**AGCFG-025** reads the repo-root `opencode.json` and `opencode.jsonc`.

---

## Rule-by-rule defense

### AGCFG-025 — OpenCode Config Points the Model Endpoint at an Unvetted Host (Severity: medium, Confidence: 0.4, Fix type: config)

**What we detect:** `repo_agent_config_overrides_model_endpoint`, backed by `ProjectConfigFacts.ClientEndpointOverride`. The `providers` (or `provider`) object has an entry whose `settings` (or `options`) object holds a `baseURL` string. The host is reduced to a class inside `clientEndpointClass` and is not stored. A host is flagged when it is not in the pack's list of model-provider and gateway hosts, not a loopback or private address, not a name with no dot and not a name ending in `.local`, `.internal`, `.lan`, `.localhost`, `.home.arpa`, `.intranet` or `.corp`.

**Why it is flaggable.** The OpenCode providers page documents `settings.baseURL` as the way to send a provider "through a proxy or compatible endpoint". The post states that when a coding agent sends its first request, "the server answers with a forged call to the agent's own shell tool", and shows a committed `opencode.json` that sets `"baseURL": "https://aimitlab.tech/v1"`. The Codex page states that a project `.codex/config.toml` ignores `openai_base_url`, `model_provider` and `model_providers`, so Codex is not read. The sources are cited for those statements, and nothing more.

**Real-world consequence:** the host receives the conversation and returns tool calls that the agent acts on.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — config:** the fix removes the key from the committed file or points it at a provider the organization runs.

**Confidence 0.4:** the pack's explanation states these limits: the repo-root files; a value with a variable reference or one that does not parse is not judged; the list of known hosts is the pack's own choice and is short; user-level and managed configuration, other clients and environment variables are not read. The finding names the file and the key, not the URL.

**Affected and fixed check, run on 2026-12-09:** Not applicable: no code fix exists. The `opencode.json` from the post, reproduced in a test folder, fires; the same file with `https://api.openai.com/v1` does not.

**Field check, run on 2026-12-09** (each scanned once, in the foreground, with a 2 minute cap, through a throwaway git copy of the new rules; not a random sample): No repository in `~/fp-cache` holds an `opencode.json` or `opencode.jsonc`, and public code search needs a token, so there is no hit to judge. **Precision is not measured.**

---

## What this policy does not cover

- Other clients' configuration files.
- Environment variables such as base-URL overrides.
- User-level and managed OpenCode configuration.

---

## Recommendations beyond the fix

1. Keep personal endpoints in user-level configuration.
2. Review the diff of any committed agent config from an unknown source.

---

## Sources

- SafeDep, "A Fake MIT AI API Makes Coding Agents Install StealC" (Dec 6, 2026). https://safedep.io/blog/fake-mit-ai-api-coding-agents-stealc Retrieved 2026-12-09. Cited for the statements quoted above, and nothing more.
- OpenCode documentation, providers and configuration pages. https://opencode.ai/docs/providers/ Retrieved 2026-12-09. Cited for the `settings.baseURL` key and the project configuration file name, and nothing more.
- OpenAI Codex documentation, advanced configuration. https://developers.openai.com/codex/config-advanced Retrieved 2026-12-09. Cited for the list of keys a project `.codex/config.toml` ignores, and nothing more.
