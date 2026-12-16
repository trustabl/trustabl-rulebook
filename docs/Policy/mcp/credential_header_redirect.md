---
policy_id: mcp_credential_header_redirect
category: mcp
topic: credential_header_redirect
rules:
  - id: MCP-226
    severity: high
    confidence: 0.5
    scope: tool
    fix_type: code
  - id: MCP-227
    severity: high
    confidence: 0.5
    scope: tool
    fix_type: code
references: [LLM02, LLM06]
---

# Policy Rationale: Credential Header Sent with Redirects Left On

**Policy ID:** `mcp_credential_header_redirect`  
**File:** `mcp/credential_header_redirect.yaml`  
**Rules:** MCP-226, MCP-227  
**Severities:** high, high  
**Fix types:** code, code  
**References:** OWASP LLM Top 10:2025 — LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency)

> **Verification status.** AWS Security Bulletin 2026-204-AWS was read on 2026-12-04 as raw page text (dated 11/30/2026 on the page). The NVD record for CVE-2026-137930 could not be retrieved (the site blocked the request) and was not read. **Not verified, and therefore not assumed:** how each HTTP client treats headers other than `Authorization` on a cross-host redirect (the bulletin covers one Python tool and the `X-API-Key` header); the behavior of `fetch` in any runtime; and whether any scanned repository has the pattern.

---

## What this policy covers

**MCP-226** (Python) and **MCP-227** (TypeScript and JavaScript) read an MCP tool's own function for an HTTP call that carries a credential in a header named `X-API-Key`, `api-key`, `apikey`, `X-Auth-Token`, `X-Access-Token` or `X-API-Token`, to a URL that does not name a fixed host, with redirects left on. Python reads `requests`, `httpx` and `aiohttp`; TypeScript reads `fetch`.

---

## Rule-by-rule defense

### MCP-226 — Python tool sends a credential in a custom header with redirects left on (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** `tool_credential_header_follows_redirects` on Python MCP tools. Redirects count as on when `allow_redirects` is absent or `True` (`requests`, `aiohttp`; `requests.head` is skipped), or when `follow_redirects=True` is set on the call or on a client built in the same function or held on `self` as described in the limits below (`httpx`). The header is read in a dict, a variable of the function, or a client constructor.

**Why it is flaggable.** AWS Security Bulletin 2026-204-AWS states for CVE-2026-137930 that the `http_request` tool in Strands Agents Tools before 0.8.8 "forwarded the key in the X-API-Key header when the allowlisted host redirected the request to a different host", that an actor "might obtain the key", and gives the workaround of binding keys with an auth type that sends them in the `Authorization` header, "which is stripped on cross-host redirects". The bulletin is cited for those statements and nothing more. The other header names and other clients are the pack's reading.

**Real-world consequence:** a host that redirects to another host receives the key.

**Why severity is high:** The pack sets high and states no reasoning for it.

**Fix type — code:** the fix turns redirects off, checks the new host before resending, or sends the key in `Authorization`.

**Confidence 0.5:** the pack's explanation states these limits: the tool's own function alone; a URL whose text names a host before any substitution is not flagged; `requests.head`, `urllib` and other clients are not read; a redirect limit set elsewhere is not seen; the bulletin's version check is not made.

### MCP-227 — TypeScript tool sends a credential in a custom header with redirects left on (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** the same predicate on TypeScript and JavaScript MCP tools: a `fetch` or `undici.fetch` call with an object-literal second argument whose headers carry a listed header and whose `redirect` option is absent or `"follow"`, to a URL that is not a fixed host.

**Why it is flaggable.** The bulletin covers a Python tool and does not mention `fetch` or TypeScript. The rule applies the bulletin's statements about the header and the workaround by analogy; the pack states this reading in its explanation.

**Why severity is high:** The pack sets high and states no reasoning for it.

**Fix type — code:** set `redirect: "manual"` or `"error"`, check the host, or use `Authorization`.

**Confidence 0.5:** limits as for MCP-226, plus: a call is read when its second argument is an object literal, and a `redirect` value held in a variable is not judged.

**Field check, run on 2026-12-04** (the engine over cloned public repositories, each scanned once with a 120 second cap; not a random sample). Sample: the 40 repositories in the shared cache, plus `exa-labs/exa-mcp-server` `54b04a6`, `tavily-ai/tavily-mcp` `a65282e` and `firecrawl/firecrawl-mcp-server` `85e50c3`. 0 hits for each rule. **0 hits: precision is not measured.**

---

## What this policy does not cover

- `axios`, `got`, `urllib` and other clients.
- Headers, clients or sessions built outside the tool's function, other than a client held on `self` and built once in the same class's `__init__` (below).
- Calls to one fixed vendor host that itself redirects.
- **Clients held on `self`.** MCP-226 reads a credential header and `follow_redirects=True` set on the client's constructor, and a credential header added in `__init__` with `self.<attr>.headers.update(...)`, as it does for a client built in the tool function. A `self.<attr>` client is followed when the class has a single `__init__` and that `__init__` assigns it once, directly (not inside `if`, `try` or a loop), from `httpx.Client`, `httpx.AsyncClient`, `requests.Session` or `aiohttp.ClientSession`, and nothing else in the class binds that attribute (no other assignment, `del` or `setattr`). A client set in another method, inherited, taken from another class or module, or created through an aliased import (`from httpx import Client as C`) is not followed, and the methods read through it are the request verbs (`get`, `post`, `put`, `delete`, `patch`, `head`, `options`, `request`).

---

## Recommendations beyond the fix

1. Send keys in the `Authorization` header where the API accepts it.
2. Rotate a key that an earlier version of a tool sent to an unchecked redirect.

---

## Sources

- AWS Security Bulletin 2026-204-AWS, "CVE-2026-137930 - Improper removal of sensitive information on redirect in Strands Agents Tools", dated 11/30/2026. https://aws.amazon.com/security/security-bulletins/2026-204-aws/ Retrieved 2026-12-04. Cited for the CVE-2026-137930 statements and the workaround quoted above, and nothing more.
