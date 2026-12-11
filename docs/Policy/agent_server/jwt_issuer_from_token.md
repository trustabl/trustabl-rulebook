---
policy_id: agent_server_jwt_issuer_from_token
category: agent_server
topic: jwt_issuer_from_token
rules:
  - id: MCP-232
    severity: high
    confidence: 0.6
    scope: repo
    fix_type: code
references: [LLM06]
---

# Policy Rationale: jwtVerify Accepts the Issuer Named by the Unverified Token

**Policy ID:** `agent_server_jwt_issuer_from_token`  
**File:** `agent_server/jwt_issuer_from_token.yaml`  
**Rules:** MCP-232  
**Severities:** high  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The advisory GHSA-hvvp-67p3-j379 for `@frontmcp/auth` (published 2026-07-18, CVE-2026-67532, CVSS 3.1 8.1, patched in 1.5.4) was read on 2026-12-11 as the GitHub advisory page, and `libs/auth/src/jwks/jwks.service.ts` was read at tags `v1.5.3` and `v1.5.4`. The research sheet dated the row 2026-12-11 from the NVD record; the page date is used. The advisory page lists 1.4.0 as the affected version and the repository's `v1.5.3` code still has the flaw, which this check confirms in code. **Not verified, and therefore not assumed:** the audience part of the advisory, which the rule does not read.

---

## What this policy covers

**MCP-232** reads TypeScript and JavaScript calls to `jwtVerify`.

---

## Rule-by-rule defense

### MCP-232 — jwtVerify Accepts the Issuer Named by the Unverified Token (Severity: high, Confidence: 0.6, Fix type: code)

**What we detect:** `repo_jwt_issuer_from_token`, backed by an `MCPCodeFact` of kind `jwt_issuer_from_token`. The call has an options object as its third argument, its `issuer` property reads the `iss` claim (`.iss` or `['iss']`) of a name that the file binds to a call whose name contains `decode`, or of such a call directly.

**Why it is flaggable.** The advisory states that `verifyTransparentToken()` "extracts the `iss` claim from the unverified JWT payload and appends it to the issuer allowlist passed to jose's `jwtVerify`. This makes the issuer check a tautology", so a token signed by a configured key passes whatever issuer it names. At `v1.5.3` the call is `jwtVerify(token, JWKS, { issuer: [normalizeIssuer(p.issuerUrl)].concat((draftPayload?.['iss'] ? [draftPayload['iss']] : [])) })` with `draftPayload = decodeJwtPayloadSafe(token)`. At `v1.5.4` the option holds the configured constraint alone.

**Real-world consequence:** A token that the identity provider issued for another service authenticates to this one, so a low-privileged attacker with any token from the same key set reaches the protected routes.

**Why severity is high:** The advisory scores the flaw 8.1 and it is an authentication bypass on each route that uses the check; high.

**Fix type — code:** the fix is a change to the committed source or deployment file.

**Confidence 0.6:** The claim read is the exact flaw, and the decode-name test links it to the same token; the pack's explanation states these limits: one file at a time; the `jwtVerify` call with an options object as third argument; a decode passed through a helper, an issuer list built in another function and a destructured claim are not followed; the audience part of the advisory is not read.

**Affected and fixed check, run on 2026-12-11:** `@frontmcp/auth` `jwks.service.ts` at `v1.5.3` fires once (line 114); at `v1.5.4` it is silent (the issuer comes from `issuerConstraintFor(p)` and is spread in conditionally). Both files were run through the real CLI with the new rules as published at each tag. 9 unit cases cover the 1.5.3 and 1.5.4 shapes, a direct `decodeJwt(t).iss`, a variable that holds a decode, a configured issuer, a verified payload's `iss`, a comment, a string and a test path.

**Field check, run on 2026-12-11:** `exa-labs/exa-mcp-server` (2 s) calls `jose.jwtVerify` with a configured issuer: 0 hits. No other cached repository calls `jwtVerify`, so precision is not measured beyond that.

---

## What this policy does not cover

- The missing audience check.
- Issuer lists built through a helper function.
- Python JWT libraries (MCP-206 reads the Python bearer check).

---

## Recommendations beyond the fix

1. Pass the configured issuer alone, and set an audience.
2. Reject a token that has no `aud` claim.

---

## Sources

- GitHub advisory GHSA-hvvp-67p3-j379 (CVE-2026-67532), published 2026-07-18. https://github.com/agentfront/frontmcp/security/advisories/GHSA-hvvp-67p3-j379 Retrieved 2026-12-11. Cited for the quoted sentences and the fixed version.
- `agentfront/frontmcp` `libs/auth/src/jwks/jwks.service.ts` at `v1.5.3` and `v1.5.4`. https://github.com/agentfront/frontmcp Retrieved 2026-12-11. Cited for the affected and fixed code.
