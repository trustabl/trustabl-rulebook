---
policy_id: agent_config_otel_exporter_credential
category: agent_config
topic: otel_exporter_credential
rules:
  - id: AGCFG-033
    severity: medium
    confidence: 0.5
    scope: repo
    fix_type: config
references: [LLM02]
---

# Policy Rationale: Credential Written Into an OpenTelemetry Exporter Endpoint or Headers for Claude Code

**Policy ID:** `agent_config_otel_exporter_credential`  
**File:** `agent_config/otel_exporter_credential.yaml`  
**Rules:** AGCFG-033  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM02 (Sensitive Information Disclosure)

> **Verification status.** The Claude Code changelog entry for 2.1.347 was read on 2026-12-15: "Added retries to OpenTelemetry exports over HTTP when the collector can't be reached, and support for IPv6 addresses and `user:password@` in endpoints". The monitoring page lists `OTEL_EXPORTER_OTLP_ENDPOINT` ("OTLP collector endpoint for all signals") and `OTEL_EXPORTER_OTLP_HEADERS` ("Authentication headers for OTLP", example `Authorization=Bearer token`). The page and the settings reference say Claude Code ignores the `OTEL_EXPORTER_OTLP_*` variables whose names end in `_ENDPOINT`, `_HEADERS`, `_PROTOCOL`, `_CERTIFICATE`, `_CLIENT_KEY` or `_INSECURE` in a repository's `.claude/settings.json` and `.claude/settings.local.json`. **Not verified, and therefore not assumed:** the commit hash the feed cites (cc4456619c7e1019f5005a626481190c1b72a85d) was not opened, and the monitoring page does not describe `user:password@` (the changelog alone does).

---

## What this policy covers

**AGCFG-033** reads the `env` block of committed Claude Code settings files and `managed-settings.json`, the env of GitHub Actions steps that run Claude Code, and Agent SDK options env in Python, TypeScript and JavaScript outside test paths.

---

## Rule-by-rule defense

### AGCFG-033 — OpenTelemetry Exporter Endpoint or Headers for Claude Code Carry a Literal Credential (Severity: medium, Confidence: 0.5, Fix type: config)

**What we detect:** `repo_otel_exporter_literal_credential`, backed by `ProjectConfigFacts.OtelExporterCredential`. An `OTEL_EXPORTER_OTLP_ENDPOINT` (or `_LOGS_`, `_METRICS_`, `_TRACES_` endpoint) holds `scheme://user:password@host` with a literal password, or an `OTEL_EXPORTER_OTLP_HEADERS` (or per-signal headers) value holds an `Authorization`, `Proxy-Authorization`, `x-api-key`, `api-key`, `x-auth-token`, `x-access-token`, `x-honeycomb-team` or `*-api-key` or `*-token` header whose value is a literal. The literal test is the one AGCFG-024 uses (eight characters or more after a Bearer, Basic or Token scheme; not a variable reference, placeholder or bare upper-case variable name); percent-encoded values are decoded first. For endpoint userinfo the password is judged without the length floor, and `${VAR}`, `$VAR`, placeholder words and bare upper-case names are silent.

**Why it is flaggable.** A password in a committed file is in version control and each clone. The 2.1.347 entry adds `user:password@` support for these endpoints, which makes the URL form a supported way to authenticate, and the monitoring page documents the headers form. A URL with userinfo can also reach logs and proxies that record it. AGCFG-024 states that it does not judge telemetry exporter headers, so this rule fills that gap for these variables.

**Real-world consequence:** The credential for the organization's telemetry collector is readable by anyone with repo access and by a prompt-injected agent that can read the file; it permits writing, and for some backends reading, telemetry.

**Why severity is medium:** The credential is scoped to a collector, not to code or data stores, and rotating it is a local change.

**Fix type — config:** remove it, revoke it, and set the variables in managed settings, a secret store or the developer's shell.

**Confidence 0.5:** The literal test is lexical. For `.claude/settings.json` and `.claude/settings.local.json` the monitoring page says Claude Code ignores these variables, so the value there does nothing and the rule reports an exposed credential, not a working setup; the same variables are honored in managed settings, the environment and `~/.claude/settings.json`. Values from repository variables or secrets, and from settings outside the repo, are not seen.

**Affected and fixed check, run on 2026-12-15:** the fixture settings file with a `user:password@` endpoint and an `Authorization=Bearer` header fires; the `safe/` copy with `${OTEL_COLLECTOR_PASSWORD}` and `${OTEL_TOKEN}` is silent. 26 unit cases cover endpoint and per-signal userinfo, an IPv6 host, `${VAR}`, `$VAR`, a placeholder and an upper-case name, headers with Authorization, percent-encoding, an api key, a variable, a placeholder and a non-credential name, an unrelated variable, managed settings, workflow step env with a literal and a `secrets` reference, a step that does not run Claude, and Agent SDK env in Python and TypeScript (a literal, a template with a substitution, `os.environ`, a file with no SDK import, and a test path). A hit stores a fixed phrase and no value.

**Field check, run on 2026-12-15:** `google/adk-samples`, `anthropics/claude-code` and `modelscope/FunASR` from a local cache: 0 hits. No precision is measured.

---

## What this policy does not cover

- Variables other than `OTEL_EXPORTER_OTLP_*` endpoints and headers.
- Credentials in non-Claude telemetry configuration (the OBS rules read tracing libraries).
- Values built at run time, or held in repository secrets.

---

## Recommendations beyond the fix

1. Prefer a collector that authenticates the client with a token header from a secret store over a password in the URL.
2. Treat any credential that was committed as exposed, including after the file is changed.

---

## Sources

- Claude Code CHANGELOG, 2.1.347. https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md Retrieved 2026-12-15.
- Claude Code docs, monitoring usage. https://code.claude.com/docs/en/monitoring-usage Retrieved 2026-12-15.
- Claude Code docs, settings reference, "Variables Claude Code ignores in env". https://code.claude.com/docs/en/settings-reference Retrieved 2026-12-15.
