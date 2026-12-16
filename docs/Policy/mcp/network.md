---
policy_id: mcp_network
category: mcp
topic: network
rules:
  - id: MCP-004
    severity: high
    confidence: 0.85
    scope: tool
    fix_type: code
  - id: MCP-024
    severity: high
    confidence: 0.6
    scope: tool
    fix_type: code
references: [LLM10]
---

# Policy Rationale: MCP Tool Network Hygiene

**Policy ID:** `mcp_network`  
**File:** `mcp/network.yaml`  
**Rules:** MCP-004, MCP-024  
**Severities:** high, high  
**Fix types:** code, code  
**References:** LLM10 (Unbounded Consumption)

> Shares the timeout threat model with
> [openai_sdk/network.md](../openai_sdk/network.md). This document covers the
> MCP-specific mechanism: a handler that blocks holds the session's reply
> channel, not just its own request.

---

## What this policy covers

Python MCP tool handlers (`applies_to: mcp_tool`) that call an outbound HTTP
client without a timeout. The match is `call_without_kwarg` with
`missing: timeout` over a fixed callee set: the `requests` module functions
(`get`, `post`, `put`, `delete`, `patch`, `head`, `request`), `requests.Session.get`
and `requests.Session.post`, the `httpx` module functions, `urllib.request.urlopen`
and bare `urlopen`, and `aiohttp.ClientSession.get` and `aiohttp.ClientSession.post`
(aliased sessions canonicalize to that form). A `timeout` kwarg present with a
literal `None` counts as missing, since `None` disables the timeout rather than
setting one.

TypeScript MCP tool handlers are covered by MCP-024 (`language: typescript`),
which matches `has_http_call_without_timeout: true`. The rule's explanation
describes the target as an outbound HTTP call (`fetch` / `axios` / `got` /
`undici`) with no deadline: no `signal`, `timeout`, or `abortSignal` option.

---

## Why unbounded network calls are a distinct concern in agent tools

A conventional web application bounds a hung outbound call at several layers it
gets for free. The application server enforces a request timeout and kills the
worker. A reverse proxy returns 504 upstream. The browser gives up and the user
reloads. The blast radius of a missing `timeout=` is one request that eventually
fails.

An MCP server has none of that. The handler runs inside the server process with
no execution bound imposed by the runtime. When `requests.get()` blocks on a host
that accepts the TCP connection and then never responds, the call does not fail;
it waits. On Linux, a `requests` call with no timeout inherits the OS socket
default, which can leave the handler blocked for minutes or indefinitely. The
`tools/call` that triggered it never returns a result.

The connecting client is holding that session open. Over stdio there is one
process serving one session, and a blocked handler stops the server responding
to anything, including tool calls the model has already queued. Over SSE or
Streamable HTTP the worker serving that session is tied up for the duration.
Either way the stall is scoped to the session, not to the one tool call, which
is what separates this from the same bug in a normal API client.

The model then makes it worse. It has no signal distinguishing "this tool is
slow" from "this tool is hung", because both look identical from its side:
nothing came back. If the host times out at the transport layer and the model
re-issues the call, a second handler blocks on the same unresponsive host while
the first is still waiting. Each retry consumes another worker and none of them
are released. That is OWASP LLM10 (Unbounded Consumption): an ordinary tool
invocation, against a host the tool author does not control, exhausts server
capacity with no attacker action required beyond being slow to answer.

MCP-024 applies the policy's premise to TypeScript: the MCP runtime does not
enforce timeouts on tool code, and a hung request inside a handler stalls the
server's response to the connecting client. Node's `fetch` is built on undici, and
the undici documentation lists no overall request timeout. It lists a
`headersTimeout` (the wait for the complete response headers) and a `bodyTimeout`,
each defaulting to 300 seconds. `bodyTimeout` measures the gap between
consecutive body chunks, so a server that keeps sending data slowly is not cut
off by it. A slow or unresponsive upstream can therefore hold the handler for
minutes, or for as long as the body keeps trickling in, and the connecting
client is left waiting on a JSON-RPC response that may arrive late or not at all.
Sources, retrieved 2026-11-05:
[undici Client options](https://github.com/nodejs/undici/blob/main/docs/docs/api/Client.md),
[undici Agent](https://github.com/nodejs/undici/blob/main/docs/docs/api/Agent.md) and
[Node.js fetch](https://nodejs.org/api/globals.html#fetch).

---

## Rule-by-rule defense

### MCP-004 — Network call has no timeout (Severity: high, Confidence: 0.85, Fix type: code)

**What we detect:**  
A call to one of the listed HTTP client callees where the `timeout` keyword
argument is absent from the call site, or is present with a literal `None`.
This is a structural check on the call's keyword arguments, not a search of the
handler body text. It resolves aliases within a single function (and a `self.<attr>` client built
once in `__init__`, see the limits below), so
`s = aiohttp.ClientSession(); s.get(url)` canonicalizes to
`aiohttp.ClientSession.get`.

**Why it is flaggable:**  
Every callee in the list defaults to no timeout when the argument is omitted.
`requests` and `urlopen` fall back to the OS socket timeout, which on most
systems is effectively unbounded. The absence of the kwarg is therefore not a
style issue; it is the mechanism by which the handler can block forever.

**Real-world consequence:**

- A `fetch_page(url)` tool calls `requests.get(url)` against a host that
  accepts the connection and stops sending. The handler never returns, the
  `tools/call` never completes, and over stdio the server stops answering the
  client entirely.
- A tool calling a third-party API during that API's outage blocks one worker
  per invocation. The model retries on transport timeout, and each retry
  consumes another worker while the earlier ones are still waiting.
- A tool that fetches a model-supplied URL lets the model choose an endpoint
  that never responds, converting a routine call into a session-level stall.

**Why severity is high and not medium:**  
The damage is not confined to the failing call. The handler holds the reply
channel for the session, so one hung request degrades every subsequent tool
call in that session, and under stdio it halts the server. There is also no
partial mitigation available outside the tool: the MCP runtime imposes no
execution bound, so nothing upstream of the handler will terminate it. Medium
would be appropriate if the failure were contained to the one call, which is
exactly the assumption that does not hold here.

**Fix type — code:**  
The timeout must be supplied at the call site (or at client construction and
threaded through), which is a source edit to the handler. No host
configuration, sandbox policy, or agent constructor parameter can inject a
timeout into a call that does not accept one.

**Confidence 0.85:**  
The gap is not uncertainty about the mechanism; a missing `timeout` on these
callees genuinely means no timeout. It reflects the limits of the callee list
and of alias resolution (one function, plus a `self.<attr>` client). **False positives:** a timeout
set somewhere the rule does not read satisfies the concern but leaves the call
site bare, so the rule fires on safe code: a `requests.Session` with a custom
transport adapter that enforces a timeout, a call already wrapped in
`asyncio.wait_for(...)`, or a client built in another function or module. A
`timeout=` on the constructor of an `httpx` or `aiohttp` client bound in the
function, such as `httpx.Client(timeout=10.0)` or
`aiohttp.ClientSession(timeout=ClientTimeout(total=10))`, or held on `self` as
described below, is read as bounded. **False negatives:** a
client aliased across a function or module boundary is not resolved, so a helper
that returns a configured session hides the call from the rule.

### MCP-024 — TypeScript MCP tool HTTP call has no timeout (Severity: high, Confidence: 0.6, Fix type: code)

**What we detect:**  
A TypeScript MCP tool handler that makes an outbound HTTP call with no
deadline, matched by `has_http_call_without_timeout: true`. The rule's
explanation names the clients (`fetch`, `axios`, `got`, `undici`) and the
missing options (`signal`, `timeout`, `abortSignal`).

**Why it is flaggable:**  
Node's `fetch` is built on undici, and the undici documentation lists no overall
request timeout. Its `headersTimeout` and `bodyTimeout` default to 300 seconds, and
`bodyTimeout` measures the gap between body chunks, so a slowly trickling body is
not cut off by it. Without one of those options, a slow or unresponsive upstream can
hold the handler for minutes, or for as long as the body keeps arriving, and the
connecting client is waiting on a JSON-RPC response that may arrive late or not at all.
([undici Client options](https://github.com/nodejs/undici/blob/main/docs/docs/api/Client.md),
retrieved 2026-11-05.)

**Real-world consequence:**

- A `fetch_page(url)` tool calls `await fetch(url)` against a host that never
  answers. The client waits on a JSON-RPC response that never arrives. It is
  left to its own timeout, an abandoned request, or a hung session, and nothing
  in the response says why.
- The same tool fetches a caller-controlled URL (MCP-013, in
  [ssrf.md](ssrf.md)). With no timeout, it can be steered at an internal host
  that never answers.

**Why severity is high:**  
The pack sets high. Its explanation gives three reasons the stall is worse than
a local failure. The stall crosses the server's trust boundary rather than
staying local: the connecting client is the one waiting on a JSON-RPC response
that never arrives. On a stdio server a single process serves the connection,
so a handler parked on a dead socket is holding it, which makes the effect
worse than one slow tool. And the exposure compounds with MCP-013, as above.

**Fix type — code:**  
The deadline is attached at the call site: a `signal` for `fetch`, a `timeout`
option for `axios` and `got`. That is an edit to the handler source.

**Confidence 0.6:**  
The pack sets confidence at 0.6 for this rule. It states no known false
positives, false negatives, or other limits for MCP-024.

---

## What this policy does not cover

- **Sessions not bound to a variable.** The callee list names
  `requests.Session.get` and `requests.Session.post`, but a session bound to a
  variable in the function (or held on `self`) is read by its verb, so
  `s.put(url)` is read as `requests.put`, which is listed. A call on a session
  built inline (`requests.Session().put(url)`), or on one created in another
  function or module, is not read, so a mutating call through it is a false
  negative.
- **`aiohttp` verbs outside `get` and `post`.** `aiohttp.ClientSession.put`,
  `.delete`, and `.patch` are not listed, so async mutating calls escape.
- **`httpx` clients not bound to a variable.** A client bound in the function
  (`c = httpx.Client()`, `async with httpx.AsyncClient() as c`) or held on `self`
  is read: `c.get(url)` is read as `httpx.get`. A client built inline
  (`httpx.Client().get(url)`), or created in another function or module, is not
  read. The list also omits `httpx.stream`.
- **HTTP clients outside the list entirely.** `urllib3` used directly,
  `http.client`, `pycurl`, and vendored SDK clients (`boto3`, `openai`,
  `stripe`) all make outbound calls the rule never inspects, and several default
  to their own timeouts, which is why they are excluded rather than an oversight.
- **Non-HTTP blocking.** Raw sockets, database drivers, gRPC channels, and
  filesystem calls on network mounts stall a handler identically and are out of
  scope for this policy.
- **Whether the timeout value is sensible.** `timeout=600` satisfies the rule
  and still stalls the session for ten minutes. The rule checks presence, not
  magnitude.
- **What happens after the timeout fires.** A handler that catches the timeout
  and retries in a loop without a ceiling passes this rule and reproduces the
  original failure. See MCP-006 for the related concern of surfacing the failure
  as a structured error rather than an opaque exception.
- **Python HTTP limits do not carry over to TypeScript.** The bullets above
  describe MCP-004's Python callee list. MCP-024 is a separate TypeScript rule,
  and the pack states no limits for it.
- **Languages other than Python and TypeScript.** `mcp/network.yaml` has
  MCP-004 (`language: python`) and MCP-024 (`language: typescript`) only.
- **Client-level timeout.** A Python client created in the tool function (`c = httpx.Client(timeout=10)` or `with httpx.Client(timeout=10) as c:`), or held on `self` and built once in `__init__`, is read as bounded: a call through it that sets no `timeout` of its own does not fire MCP-004. `timeout=None` on the client or on the call still fires, and so does a client with no timeout. A timeout passed as a variable (`timeout=<name>`) is read as bounded whatever the variable holds, so a variable that can be `None` at run time is a false negative. A `**` spread in the constructor is also read as bounded.
- **Clients held on `self`.** The checks on this page read a call through such a client like a call through a local one, within the rule's callee list. A `self.<attr>` client is followed when the class has a single `__init__` and that `__init__` assigns it once, directly (not inside `if`, `try` or a loop), from `httpx.Client`, `httpx.AsyncClient`, `requests.Session` or `aiohttp.ClientSession`, and nothing else in the class binds that attribute (no other assignment, `del` or `setattr`). A client set in another method, inherited, taken from another class or module, or created through an aliased import (`from httpx import Client as C`) is not followed, and the methods read through it are the request verbs (`get`, `post`, `put`, `delete`, `patch`, `head`, `options`, `request`).

---

## Recommendations beyond the fix

```python
import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fetcher")

# One client, one explicit timeout budget, reused across calls.
_client = httpx.Client(
    timeout=httpx.Timeout(connect=3.0, read=10.0, write=10.0, pool=3.0),
    limits=httpx.Limits(max_connections=10),
)


@mcp.tool()
def fetch_page(url: str) -> dict:
    """Fetch a URL and return its text. Times out rather than stalling the
    session; the caller receives a structured error it can act on."""
    try:
        response = _client.get(url, timeout=10.0)
        response.raise_for_status()
    except httpx.TimeoutException:
        return {"ok": False, "error": "timeout", "url": url}
    except httpx.HTTPStatusError as exc:
        return {"ok": False, "error": "http_status",
                "status": exc.response.status_code, "url": url}
    return {"ok": True, "status": response.status_code, "text": response.text}
```

1. Set the timeout at the call site even when the client already carries one.
   It costs nothing, it survives refactors that swap the client, and it is what
   this rule can actually see.
2. Split connect and read budgets rather than passing a single number. A host
   that refuses to connect should fail in seconds; a large download legitimately
   needs longer to read.
3. Return the timeout as a structured tool result, not an uncaught exception.
   An opaque protocol error gives the model nothing to reason about and invites
   a blind retry, which is how one slow host becomes several blocked workers
   (see MCP-006).
4. Cap concurrency with `httpx.Limits` or an equivalent pool bound, so that
   even correctly timed-out calls cannot occupy every worker at once during an
   upstream outage.
5. Never pass `timeout=None` to silence the rule. It disables the timeout
   entirely and is treated as missing by design.

The TypeScript equivalent for MCP-024:

```typescript
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "fetcher", version: "1.0.0" });

server.registerTool(
  "fetch_page",
  {
    description:
      "Fetch a URL and return its text. Times out after 15 seconds and " +
      "returns a structured error instead of waiting.",
    inputSchema: { url: z.string().url() },
  },
  async ({ url }) => {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(15_000) });
      const text = await response.text();
      return { content: [{ type: "text", text }] };
    } catch (err) {
      const timedOut = err instanceof DOMException && err.name === "TimeoutError";
      return {
        isError: true,
        content: [{ type: "text", text: timedOut ? `timeout fetching ${url}` : `fetch failed: ${url}` }],
      };
    }
  },
);
```

6. Attach a deadline to every outbound call. On runtimes without
   `AbortSignal.timeout`, create an `AbortController`, abort it from a
   `setTimeout`, pass `controller.signal`, and clear the timer in a `finally`.
   `axios` and `got` take a `timeout` option directly.
7. Return the abort as a structured tool result the model can act on, so the
   client learns the upstream was unreachable rather than waiting on a response
   that is not coming.