---
policy_id: agent_config_mcp_credential_literal
category: agent_config
topic: mcp_credential_literal
rules:
  - id: AGCFG-024
    severity: high
    confidence: 0.75
    scope: repo
    fix_type: code
references: [LLM02, LLM06]
---

# Policy Rationale: Static Credential on an Outbound MCP or Tool Connection

**Policy ID:** `agent_config_mcp_credential_literal`  
**File:** `agent_config/mcp_credential_literal.yaml`  
**Rules:** AGCFG-024  
**Severities:** high  
**Fix types:** code  
**References:** LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency)

> **Verification status.** Read as raw text on 2026-12-07: RFC 8693 (OAuth 2.0 Token Exchange,
> `rfc-editor.org/rfc/rfc8693.txt`, section 4.1 on the `act` claim) and Okta's blog post
> "What is Agent Gateway?" (`okta.com/blog/product-innovation/okta-agent-gateway-runtime-security/`,
> `datePublished` 2026-10-08), plus the earlier Okta post "The AI security blind spot in your
> enterprise" (23 July 2026). **Not verified, and therefore not assumed:** what Agent Gateway does
> with a static credential other than the platform key plus `user_id` parameter that the October post
> describes; how often public repositories commit such headers (the field precision of this rule is
> reported in the batch report, not here); the header-name list and the 8-character floor, which are
> this pack's choices and come from no standard.

---

## What this policy covers

An agent reaches a remote MCP server or a tool API with a credential. This policy has one rule,
**AGCFG-024**, which flags that credential when it is written into the file as a literal. It is repo
scope and reports one finding per site, and the pack loads for every scan.

---

## Rule-by-rule defense

### AGCFG-024 — Static credential is written into an MCP client config or a request header (Severity: high, Confidence: 0.75, Fix type: code)

**What we detect:** a credential header with a literal value in one of two places.

- A committed MCP client config (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `.gemini/settings.json`, `.amazonq/mcp.json`, `.codex/config.toml`) whose server entry has a
  remote `url` or `httpUrl` and a `headers` map (Codex: `http_headers`) holding `Authorization`,
  `X-API-Key`, `api-key`, `X-Auth-Token`, `X-Access-Token` or `X-API-Token`. Backed by
  `ProjectConfigFacts.HardcodedMCPCredential`.
- Python and TypeScript source outside test paths: a dict or object entry with one of those names, or
  `authorization_token` (the key Anthropic's MCP connector takes on a server definition), whose value is
  a string literal; `headers["Authorization"] = "..."` and `headers.set("Authorization", "...")`; and,
  in a file that mentions `fastmcp`, a literal token in `BearerAuth` or in the `auth` option of
  `StreamableHttpTransport` and `SSETransport`. Source hits are appended to the same list by
  `analysis.DiscoverHardcodedMCPCredentials`. Gated by `repo_mcp_hardcoded_credential`.

A value counts as a literal when it is a plain string of at least 8 characters after an optional
`Bearer`, `Basic` or `Token` scheme, with no whitespace.

What is not flagged: `${VAR}`, `${env:VAR}`, `$VAR`, `%VAR%`, `{{VAR}}`, `<VAR>` and `env:` references;
empty values and placeholders (`your-key-here`, `xxx`, `changeme`, `example`, `dummy` and similar); a
bare upper-case variable name; values read through `os.environ`, `os.getenv`, `process.env` or a
secret-manager call; f-strings, templates with a substitution, concatenations and values held in
variables; a stdio server entry; and any file under a test path.

**Why it is flaggable.**

- A literal in a committed file is in version control, in every clone and in every copy of the agent's
  configuration, and it has no expiry of its own. Okta's July 2026 post describes the same pattern: a
  developer drops a personal access token and a Slack token into the agent's configuration, and "if a
  poisoned prompt compromises that agent, the tokens go with it".
- RFC 8693 defines the delegation alternative. A token carries the subject (`sub`) it is for and, in
  the `act` claim, the actor "to whom authority has been delegated" (section 4.1). A shared literal key
  names neither.
- Okta's 8 October 2026 post says Agent Gateway "implements RFC 8693 delegation, requiring every tool
  call to present a credential issued by your identity provider containing two distinct identity
  claims": the user (`sub`) and the agent (`act`). It contrasts this with a gateway that takes a
  platform key in the `Authorization` header and the user as a `user_id` parameter, and says of that
  form that Agent Gateway "does not accept this type of credential at all". The post does not say what
  the gateway does with any other static credential, and this rule does not claim it.

**Real-world consequence:** anyone who can read the file holds the access, the credential cannot be
revoked per user or per agent without rotating it everywhere, and calls made with it carry no user and
no agent identity.

**Why severity is high:** a working credential committed to a repository is exposed to every reader of
the repository and to the agent, which can read its own configuration. The pack states no other
reasoning.

**Fix type — code:** the fix edits the file: read the credential from the environment or a secret
manager, or use a variable reference the client expands. For a gateway or a server that supports OAuth,
use a short-lived delegated token (an OAuth access token, or one from RFC 8693 token exchange).

**Confidence 0.75:** the match is a literal in a credential header, which is a strong signal, but the
rule cannot tell a live credential from a made-up one. The pack's explanation states these limits:

- It reads the text of the file only; whether the literal is live is not checked, and the value is never
  stored or printed.
- A key in a URL query string, a credential in a request body, an `api_key` argument of a model or
  other SDK client, a credential in a stdio server's `env` (MCPCFG-004 judges those servers) and a
  header name outside the list are not judged.
- The opt-in `--secret-scan` rule SECRET-LIT-001 matches vendor-prefixed token formats in any text file
  regardless of context. AGCFG-024 reads the header or option, so it also reports a literal with no
  known prefix, and a token of a known format in a header can be reported by both.

---

## What this policy does not cover

- The absence of OAuth or of token exchange, the `act` claim, and whether the agent acts for a user.
- Credentials in URLs, bodies, stdio `env` maps, `.env` files and model-provider clients.
- Whether a literal is a real secret.

---

## Recommendations beyond the fix

```json
{ "mcpServers": { "crm": { "url": "https://mcp.example.com", "headers": { "Authorization": "Bearer ${CRM_TOKEN}" } } } }
```

```python
headers = {"Authorization": f"Bearer {os.environ['CRM_TOKEN']}"}
```

1. Rotate any credential that has been committed; removing it from the file does not remove it from
   history.
2. Prefer a short-lived token issued per user and agent over a long-lived key, where the server or
   gateway supports it.

---

## Sources

Retrieved 2026-12-07.

- RFC 8693, OAuth 2.0 Token Exchange, `rfc-editor.org/rfc/rfc8693.txt`, section 4.1 ("act" claim).
- Okta, "What is Agent Gateway?", 8 October 2026,
  `okta.com/blog/product-innovation/okta-agent-gateway-runtime-security/`.
- Okta, "The AI security blind spot in your enterprise", 23 July 2026,
  `okta.com/blog/product-innovation/agent-gateway-runtime-governance/`.
