---
policy_id: agent_server_mcp_listen_without_host
category: agent_server
topic: mcp_listen_without_host
rules:
  - id: MCP-231
    severity: high
    confidence: 0.5
    scope: repo
    fix_type: code
references: [LLM06]
---

# Policy Rationale: MCP HTTP Server Calls listen with a Port and No Host

**Policy ID:** `agent_server_mcp_listen_without_host`  
**File:** `agent_server/mcp_listen_without_host.yaml`  
**Rules:** MCP-231  
**Severities:** high  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The advisory GHSA-7fcv-4hr6-54fw for `@mobilenext/mobile-mcp` (published 2026-12-08 in the GitHub advisory database, CVE-2026-108391, fixed in 0.0.51) was read on 2026-12-11 through the GitHub advisory API, and the source of `src/index.ts` was read at tags `0.0.50` and `0.0.51`. The rule sits in the `agent_server` pack and has the prefix of the `mcp` pack, because the `mcp` pack loads when a tool is discovered and the server file may register none.

---

## What this policy covers

**MCP-231** reads TypeScript and JavaScript files that mount an MCP SSE or Streamable HTTP transport.

---

## Rule-by-rule defense

### MCP-231 — MCP HTTP Server Calls listen with a Port and No Host (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** `repo_mcp_listen_without_host`, backed by an `MCPCodeFact` of kind `listen_without_host` from `analysis/static_batch14.go`. The file imports an `@modelcontextprotocol/` package, names `SSEServerTransport` or a Streamable HTTP server transport, and its text outside comments names none of authorization, bearer, auth, an API key, `allowedHosts` or passport. The call is `<receiver>.listen(port)` or `<receiver>.listen(port, callback)`; an object argument, a socket-path string and a template string are skipped.

**Why it is flaggable.** The advisory states: "`app.listen(port, callback)` was called without a host, so Express bound to `0.0.0.0` while the log message printed `localhost`." Node binds all interfaces when `listen` is given no host. The advisory adds that the `/mcp` endpoints had "no middleware: no API key, bearer token, CORS restriction or IP allowlist", so any machine on the same network could invoke the server's tools.

**Real-world consequence:** A machine on the same network as the developer can call each tool of the server (in the advisory: screenshots of attached devices, app installs, keystrokes and URL opens), without credentials.

**Why severity is high:** The tools run with the developer's access, and the exposure needs network adjacency and nothing else; high, not critical, because a server on a host with no other network exposure has a smaller reach.

**Fix type — code:** the fix is a change to the committed source or deployment file.

**Confidence 0.5:** The call shape is the one in the advisory, and the credit list is deliberately wide, so a server with its protection in this file stays silent. The pack's explanation states these limits: one file at a time; `listen(port)` and `listen(port, callback)` are the shapes read; a host in an options object or a variable is not judged; Hono and Fastify `serve` calls are not read; a server protected in another file can still match; MCP-203 reads a literal wildcard host and does not overlap.

**Affected and fixed check, run on 2026-12-11:** mobile-mcp `0.0.50` (`app.listen(port, () => ...)`, SSE transport, no authentication) fires once on `src/index.ts`; `0.0.51` (`app.listen(port, host, () => ...)`, with a `MOBILEMCP_AUTH` bearer check) is silent. Both were run through the real CLI with the new rules on the upstream file as published at each tag. 12 unit cases cover the host argument, a loopback literal, an options object, a socket path, auth named in the file, a non-MCP file, a comment, a string and a test path.

**Field check, run on 2026-12-11:** `exa-labs/exa-mcp-server` (2 s): its one `listen` call passes a host, 0 hits. `firecrawl/firecrawl-mcp-server` (9 s): its one `listen` call passes a host, 0 hits. `getsentry/sentry-mcp` (0.1 s, a short report): its `listen` calls pass a host or sit in test files, 0 hits. `modelcontextprotocol/servers` (29 s): 0 hits. No true positive appeared in these repositories, so precision is not measured.

---

## What this policy does not cover

- `serve` from `@hono/node-server`, Fastify and other frameworks.
- A host held in a variable or an options object.
- Python servers (uvicorn and the Python SDK default to loopback).

---

## Recommendations beyond the fix

1. Take the host from a flag with a default of `localhost`, as the fixed release does.
2. Add bearer authentication and an allowed-host check before binding a non-loopback address.

---

## Sources

- GitHub advisory GHSA-7fcv-4hr6-54fw (CVE-2026-108391). https://github.com/advisories/GHSA-7fcv-4hr6-54fw Retrieved 2026-12-11. Cited for the quoted sentences and the fixed version.
- `mobile-next/mobile-mcp` `src/index.ts` at tags `0.0.50` and `0.0.51`. https://github.com/mobile-next/mobile-mcp Retrieved 2026-12-11. Cited for the affected and fixed code.
