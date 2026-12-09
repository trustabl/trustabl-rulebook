---
policy_id: mcp_host_header_gate
category: mcp
topic: host_header_gate
rules:
  - id: MCP-228
    severity: high
    confidence: 0.5
    scope: repo
    fix_type: code
references: [LLM06]
---

# Policy Rationale: Management Routes Limited to Local Callers by the Host Header

**Policy ID:** `mcp_host_header_gate`  
**File:** `mcp/host_header_gate.yaml`  
**Rules:** MCP-228  
**Severities:** high  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** GitHub advisory GHSA-f8rf-rcrx-h6r9 was read on 2026-12-07 through the GitHub advisory API (raw JSON text); its record shows CVE-2026-137189, published 2026-11-30, affected `jupyter-mcp-server` before 2.1.3, patched in 2.1.3. The source of `jupyter_mcp_server/server.py` was read at tags `v2.1.2` and `v2.1.3` from a clone made on 2026-12-07. **Not verified, and therefore not assumed:** how any other server behind a proxy sets the Host header; whether a repository that matches has a token, a loopback bind or a proxy that protects the route.

---

## What this policy covers

**MCP-228** reads Python files that import `starlette` or `fastapi` and TypeScript or JavaScript files that import `express`. It flags a function that reads the request Host (`request.url.hostname`, `request.headers["host"]`, `request.headers.get("host")`, `req.hostname`, `req.headers.host`, `req.headers["host"]`, `req.get("host")`) and tests it against `localhost`, `127.0.0.1` and `::1`, on a path that names an admin, management, internal, debug or shutdown route, in a file that reads no peer address.

---

## Rule-by-rule defense

### MCP-228 — Management routes are limited to local callers by the Host header alone (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** `repo_http_host_only_local_gate`, backed by an `MCPCodeFact` of kind `host_only_local_gate`. The loopback test is a literal, a name bound to a set of loopback names and nothing else, or a same-file helper that uses them. The function must read the request path, or the file must register a route whose path names one of the words above. A file that names a peer-address read (`request.client`, `scope["client"]`, `remoteAddress`, `req.ip`) is not judged.

**Why it is flaggable.** The advisory states that the check "reads Starlette's parsed URL, which is built from the client-supplied `Host` header whenever one is present - not from the actual TCP peer address", and that "a single request with a forged `Host: localhost` header, regardless of where it actually originates, passes the check". Its suggested fix is to "check the actual ASGI `scope["client"]` peer address". The fixed source at `v2.1.3` adds a helper that reads `request.client` and calls it from the same `dispatch` method, after the Host test. The advisory is cited for those statements and nothing more. The Express forms and the other Host spellings are the pack's reading of the same mechanism.

**Real-world consequence:** a caller on another machine reaches routes meant for the local host.

**Why severity is high:** The pack sets high and states no reasoning for it.

**Fix type — code:** the fix checks the peer address in addition to the Host, requires a token on the route and binds to a loopback address.

**Confidence 0.5:** the pack's explanation states these limits: one file at a time; a peer read anywhere in the file silences the rule, because the fix moved the read into a helper; a loopback list read from configuration is not seen; a proxy, a token or a loopback bind is not read, so the rule can fire on a protected route. Files under test paths are not judged. The rule applies to repositories where tool discovery loads the `mcp` pack.

**Affected and fixed check, run on 2026-12-07** with the engine on the cloned repository: `datalayer/jupyter-mcp-server` at `v2.1.2` fires once (`jupyter_mcp_server/server.py`, line 133); at `v2.1.3` and at `v2.2.6` it does not fire.

**Field check, run on 2026-12-07** (the engine over cloned public repositories, each scanned once with a 120 second cap; not a random sample): `modelcontextprotocol/python-sdk` `77001c9`, `open-webui/mcpo` `97941f1`, `PrefectHQ/fastmcp` `8202f04`, `google/adk-samples` `252a57c`, `sooperset/mcp-atlassian` `29518e3`, `getsentry/sentry-mcp` `713b680`, `modelcontextprotocol/servers` `c799c85`, `oraios/serena` `23c06ff`, `openlit/openlit` `94dbfd1`. 0 hits. **0 hits: precision is not measured.** `rocketride-org/rocketride-server` ran past the cap and was skipped.

---

## What this policy does not cover

- A Host test that sits in a different file from the route, or a list of hosts read from configuration.
- Servers in other languages or other web frameworks.
- Whether the route needs a token.

---

## Recommendations beyond the fix

1. Keep the Host check as the DNS-rebinding defense and add the peer check next to it.
2. Add a regression test that sends a forged `Host: localhost` from a non-local address.

---

## Sources

- GitHub advisory GHSA-f8rf-rcrx-h6r9, "Jupyter MCP Server: Host-header spoof bypasses the CVE-2026-77359/GHSA-9x8x-crjq-g64h fix" (CVE-2026-137189, published 2026-11-30). https://github.com/advisories/GHSA-f8rf-rcrx-h6r9 Retrieved 2026-12-07. Cited for the statements quoted above and the affected and patched versions, and nothing more.
- `datalayer/jupyter-mcp-server`, `jupyter_mcp_server/server.py` at tags `v2.1.2` and `v2.1.3`. https://github.com/datalayer/jupyter-mcp-server Retrieved 2026-12-07. Cited for the shape of the affected and fixed code, and nothing more.
