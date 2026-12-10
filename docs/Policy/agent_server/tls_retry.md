---
policy_id: agent_server_tls_retry
category: agent_server
topic: tls_retry
rules:
  - id: AGSRV-004
    severity: high
    confidence: 0.6
    scope: repo
    fix_type: code
references: [LLM02]
---

# Policy Rationale: TLS Verification Turned Off After a Certificate Error

**Policy ID:** `agent_server_tls_retry`  
**File:** `agent_server/tls_retry.yaml`  
**Rules:** AGSRV-004  
**Severities:** high  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM02 (Sensitive Information Disclosure)

> **Verification status.** GitHub advisory GHSA-mxwj-93g9-cc5r was read on 2026-12-09 through the repository security advisory API (raw JSON text); its record shows no CVE ID, published 2026-11-08, CWE-295, `nanobot-ai` 0.1.4 through 0.4.0, patched in 0.4.1. The source of `nanobot/providers/openai_codex_provider.py` was read at tags `v0.4.0` and `v0.4.1` of `HKUDS/nanobot` from a clone. **Not verified, and therefore not assumed:** the CVE ID of 2026-11-26 that a research sheet lists for this advisory is not on the advisory page; whether a retry in another repository is gated on a development flag.

---

## What this policy covers

**AGSRV-004** reads Python except clauses. It flags a clause that names a certificate failure and, inside the clause, turns TLS verification off. The pack loads for each scan, because the code sits in client modules that need not register a tool the engine can discover.

---

## Rule-by-rule defense

### AGSRV-004 — TLS Verification Turned Off After a Certificate Error (Severity: high, Confidence: 0.6, Fix type: code)

**What we detect:** `repo_tls_verify_off_in_cert_handler`, backed by an `MCPCodeFact` of kind `tls_verify_off_in_cert_handler`. The clause names a certificate failure through the exception type `SSLCertVerificationError`, `CertificateError` or `SSLError`, or through the text `CERTIFICATE_VERIFY_FAILED` or `certificate verify failed`. Inside the clause, outside string literals and comments, a keyword argument `verify`, `verify_ssl`, `ssl_verify` or `ssl` is `False` or `CERT_NONE`, `verify_mode` is set to `CERT_NONE`, `check_hostname` is set to `False`, or `ssl._create_unverified_context` is named.

**Why it is flaggable.** The advisory states that the provider "could retry an authenticated API request without TLS certificate or hostname verification after a certificate verification failure" and that "an attacker able to intercept the connection could impersonate the endpoint, obtain the bearer token and request contents, or alter the response". It states that the fix "keeps TLS verification enabled and does not automatically retry with verification disabled". In `v0.4.0` the retry sits in an `except Exception` clause that tests for `CERTIFICATE_VERIFY_FAILED` and then passes `verify=self._ssl_context(verify=False)`; at `v0.4.1` it is gone. The advisory is cited for those statements and nothing more.

**Real-world consequence:** a person on the network path presents any certificate and receives the bearer token and the request body.

**Why severity is high:** The pack sets high and states no reasoning for it.

**Fix type — code:** the fix removes the retry and trusts a private authority through a certificate bundle.

**Confidence 0.6:** the pack's explanation states these limits: Python; one except clause at a time; the certificate failure must be named in the clause; a helper called from the clause that turns verification off is not followed; TypeScript options such as `rejectUnauthorized` are not read; a retry gated on a development flag is not told apart. Files under test paths are not judged.

**Affected and fixed check, run on 2026-12-09:** `HKUDS/nanobot` at `v0.4.0` (`8f7a7d1`) fires once (`nanobot/providers/openai_codex_provider.py`, line 348); at `v0.4.1` (`3404fe8`) it does not fire. The whole-repository scan of `v0.4.1` took longer than 2 minutes, so both tags were compared on the `nanobot/providers` folder, which holds the file.

**Field check, run on 2026-12-09** (each scanned once, in the foreground, with a 2 minute cap, through a throwaway git copy of the new rules; not a random sample): `pipeshub-ai/pipeshub-ai` at `7c9fbbd` (`backend/python/harness_core`, 723 Python files). 0 hits; its handlers for `ssl.SSLError` log and re-raise and are silent. **Precision is not measured: no hit exists to judge outside the advisory's own code.**

---

## What this policy does not cover

- TypeScript and JavaScript options that turn verification off.
- A retry in a helper function called from the handler.
- A certificate failure tested in an `if` outside the except clause.

---

## Recommendations beyond the fix

1. Add a test that makes the server present an untrusted certificate and expects the call to fail.
2. Document how to trust a private certificate authority.

---

## Sources

- GitHub advisory GHSA-mxwj-93g9-cc5r, "OpenAI Codex provider retries without TLS certificate verification" (no CVE ID on the page, published 2026-11-08). https://github.com/HKUDS/nanobot/security/advisories/GHSA-mxwj-93g9-cc5r Retrieved 2026-12-09. Cited for the statements quoted above and the affected and patched versions, and nothing more.
- `HKUDS/nanobot`, `nanobot/providers/openai_codex_provider.py` at tags `v0.4.0` and `v0.4.1`. https://github.com/HKUDS/nanobot Retrieved 2026-12-09. Cited for the shape of the affected and fixed code, and nothing more.
