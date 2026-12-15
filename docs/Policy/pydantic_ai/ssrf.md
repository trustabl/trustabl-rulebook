---
policy_id: pydantic_ai_ssrf
category: pydantic_ai
topic: ssrf
rules:
  - id: PYD-005
    severity: high
    confidence: 0.8
    scope: tool
    fix_type: code
  - id: PYD-015
    severity: medium
    confidence: 0.6
    scope: tool
    fix_type: code
references: [LLM06, LLM02, LLM01]
---

# Policy Rationale: Pydantic AI SSRF Safety

**Policy ID:** `pydantic_ai_ssrf`  
**File:** `pydantic_ai/ssrf.yaml`  
**Rules:** PYD-005, PYD-015  
**Severities:** high, medium  
**Fix types:** code, code  
**References:** LLM06 (Excessive Agency), LLM02, LLM01

---

## What this policy covers

Pydantic AI tool function bodies that issue an outbound HTTP request to a
non-literal URL. **PYD-005** uses the `has_dynamic_url_call` predicate: a request
call (`requests.*`, `httpx.*`, `urllib`, an aiohttp session, …) whose URL argument
is built from a parameter, an f-string, or a concatenation rather than a fixed
string literal. A request to a hard-coded constant URL does not fire.

This rule covers SSRF reached by *hand-rolled* fetches inside a tool body. The
model-chosen URLs of Pydantic AI's native `WebFetchTool` / `UrlContextTool` are a
separate agent-scope concern (PYD-103, agent_safety.md).

---

## Why SSRF is a distinct concern in Pydantic AI tools

When the request URL is a literal, the developer chose the destination. When it is
built from a tool argument, the *model* chooses the destination at call time — and
in a Pydantic AI agent the model's choices are reachable by prompt injection. A
server-side request originates from inside the agent's network, so it can reach
what an external caller cannot: internal services on private CIDRs, localhost admin
ports, and the cloud metadata endpoint (169.254.169.254) that hands out short-lived
IAM credentials. A single injected instruction that redirects the fetch to the
metadata endpoint exfiltrates those credentials through the model's next output,
and the fetched body re-enters the conversation as untrusted text — a second-order
injection channel.

Pydantic AI's own history makes the point concrete: its built-in URL fetchers have
had to harden against exactly this class of bug. CVE-2026-46678 and CVE-2026-25580
cover a metadata-endpoint blocklist that could be bypassed — for example via DNS
rebinding or alternate IP encodings — meaning even a fetcher that *tries* to block
internal addresses was evadable. A hand-rolled `requests.get(url)` that does no
validation at all is strictly more exposed than those patched built-ins, which is
why a model-controlled request target is high-severity excessive agency (LLM06).

---

## Rule-by-rule defense

### PYD-005 — Tool fetches a caller-controlled URL (Severity: high, Confidence: 0.8, Fix type: code)

**What we detect:** a Pydantic AI tool body that issues an HTTP request whose URL
is non-literal — built from a parameter or interpolated value (predicate
`has_dynamic_url_call`).

**Why it is flaggable:** a model-controlled request target lets a prompt injection
point the request at internal services or the metadata endpoint, and feeds the
response back into the conversation as untrusted text.

**Real-world consequence:** a `fetch_url(url)` tool calling `requests.get(url)` is
injected with
`url="http://169.254.169.254/latest/meta-data/iam/security-credentials/role"`; the
returned credentials are exfiltrated through the model's next reply — the same
metadata-endpoint vector the SDK's built-in fetchers were patched against
(CVE-2026-46678 / CVE-2026-25580), but with no blocklist at all.

**Why severity is high and not critical:** SSRF is serious but its blast radius
depends on the host's network position (a host with no reachable internal services
or metadata endpoint gets far less); it is not the unconditional code execution the
engine reserves critical for. **Fix type — code:** constraining or hard-coding the
destination is an edit to the tool body. **Confidence 0.8:** the predicate flags a
non-literal URL, so it over-fires when the dynamic part is already validated against an allow-list inside the body under a name outside the Allow-list credit set, and under-fires when
the URL is assembled in a helper in another module.

### PYD-015 — Pydantic AI tool fetches an allow-listed host without pinning https:// (Severity: medium, Confidence: 0.6, Fix type: code)

**What we detect:** a Python tool whose body checks the destination host against a named allow-list (the same `has_body_text` credit that silences PYD-005) and makes a recognized HTTP call (`requests`/`httpx`/`urllib`/aliased clients) with a dynamic URL that neither starts with a literal `https://` prefix nor is guarded by a scheme check (`.scheme ==`/`!=`/`in`/`not in`, `startswith("https://")`). Backed by `has_unpinned_scheme_url_call`, which treats an f-string, `+` concatenation, `%`-format, or `.format()` call whose leftmost literal starts with `https://` as pinned.

**Why it is flaggable:** the allow-list (PYD-005's credit) constrains *where* the request goes, not *how*. An `http://` URL for an allowed
host passes the host check, so request headers (API keys, bearer tokens) and bodies travel in cleartext, and a network-path attacker can read
them or rewrite the response. The response re-enters the model's context as trusted tool output, which makes tampering a prompt-injection channel.
A redirect from the allowed host to `http://` has the same effect.

**Real-world consequence:** credential and data disclosure to anyone on the network path (shared Wi-Fi, compromised proxy, hostile egress hop)
and integrity loss of the content the model reasons over.

**Why medium / 0.6:** medium rather than PYD-005's high because the host is already bounded, so the residual risk needs a network-path attacker
rather than just a prompt injection. Confidence is 0.6 because the scheme may be enforced where this rule cannot see it: a helper defined in
another function or module, a base URL configured on a client object, or a prefix built on an earlier line and passed by identifier.

**Staging:** the rule requires the allow-list credit to be present, so PYD-005 and PYD-015 never fire on the same tool: SSRF first, then HTTPS once a host
allow-list exists.

**What this does not cover:** a fully literal `http://` URL (not dynamic, so outside the SSRF family); scheme validation in another function
or file; HTTPS downgrade via a redirect chain the rule cannot trace; and HSTS or transport policy configured outside the tool body.

**Safe-code recommendation:**

```python
ALLOWED_HOSTS = {"api.example.com"}

def fetch(path: str) -> str:
    url = f"https://api.example.com/{quote(path)}"   # scheme is a literal
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return requests.get(url, timeout=10, allow_redirects=False).text
```

---

## Allow-list credit

PYD-005 used to fire on every non-literal destination, including tools that had already constrained the host, which made the rule a false-positive source for exactly the code that followed its own fix advice. The match is now `has_dynamic_url_call` **and not** a recognized host allow-list in the tool body. Severity, confidence and scope are unchanged.

**Python (PYD-005).** The rule is silenced when the function body contains a hostname membership test against a named allow-list: `.hostname not in`, `.netloc not in`, or one of `ALLOWED_HOSTS`, `ALLOWED_DOMAINS`, `allowed_hosts`, `allowed_domains`, `HOST_ALLOWLIST`, `host_allowlist` (predicate `not: has_body_text`). A bare `.hostname in` is deliberately *not* credited, because it cannot tell an allow-list from a deny-list.

The credit is textual and body-local. It does not verify that the allow-list is correct, that the check runs before the request, or that the request cannot be redirected to a host outside it; HTTPS-only enforcement and a redirect cap are recommended in each rule's fix text but are not separately detected.

---

## What this policy does not cover

- The model-chosen URLs of Pydantic AI's native `WebFetchTool` / `UrlContextTool`
  — those are flagged at agent scope by **PYD-103** (agent_safety.md).
- A request whose URL is dynamic but already validated against an allow-list inside the tool body under a name the rule does not recognize — the credit only sees the names listed under Allow-list credit, so it still fires (a known false positive).
- A fetch assembled in a helper in another module — the body-only walk misses it.
- DNS-rebinding and time-of-check/time-of-use attacks against an allow-list that
  checks the hostname but not the resolved IP — the very bypass class the SDK's own
  CVEs describe. The rule flags the unvalidated fetch; it does not verify the
  *quality* of any validation present.
- Exfiltration or internal access through non-HTTP primitives (raw sockets, DNS,
  SMTP) belongs to other concerns.
- An allow-list enforced in a helper or middleware outside the tool body, an allow-list check that uses a name outside the recognized set, and a membership test that is unrelated to the URL host but happens to sit beside a `.host` read (TypeScript over-credit). Redirects and non-HTTPS schemes are not detected.
- **Clients held on `self`.** The Python dynamic-URL and unpinned-scheme checks on this page read a call through such a client like a call through a local one. A `self.<attr>` client is followed when the class has a single `__init__` and that `__init__` assigns it once, directly (not inside `if`, `try` or a loop), from `httpx.Client`, `httpx.AsyncClient`, `requests.Session` or `aiohttp.ClientSession`, and nothing else in the class binds that attribute (no other assignment, `del` or `setattr`). A client set in another method, inherited, taken from another class or module, or created through an aliased import (`from httpx import Client as C`) is not followed, and the methods read through it are the request verbs (`get`, `post`, `put`, `delete`, `patch`, `head`, `options`, `request`).

---

## Recommendations beyond the fix

```python
import ipaddress, socket
from urllib.parse import urlparse
import requests
from pydantic_ai import Agent

agent = Agent("openai:gpt-4o")
ALLOWED_HOSTS = {"api.example.com"}

@agent.tool_plain
def get_status(path: str) -> str:
    """Fetch a status path from the vetted API host only."""
    url = f"https://api.example.com/{path.lstrip('/')}"   # host is fixed
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        return "error: host not allowed"
    ip = ipaddress.ip_address(socket.gethostbyname(host))   # re-check resolved IP
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return "error: resolves to a non-public address"
    return requests.get(url, timeout=10, allow_redirects=False).text
```

1. If the tool only ever talks to one service, hard-code the base URL and accept
   only a path or query from the model — never a full URL.
2. When a host must be dynamic, validate it against an allow-list, resolve the
   hostname, and re-check the *resolved IP* against private / loopback / link-local
   ranges — this is the step that defeats the DNS-rebinding bypass the SDK's CVEs
   describe.
3. Disable redirect following (or validate each hop) so a 302 cannot bounce the
   request into an internal address, and always pass `timeout=`.
4. Treat the fetched body as untrusted — keep it out of the system prompt and do
   not let it expand the agent's permissions.
