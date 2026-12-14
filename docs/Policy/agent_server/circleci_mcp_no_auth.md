---
policy_id: agent_server_circleci_mcp_no_auth
category: agent_server
topic: circleci_mcp_no_auth
rules:
  - id: AGSRV-006
    severity: critical
    confidence: 0.6
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: CircleCI MCP Server Run on the Remote Transport With Request Authentication Off

**Policy ID:** `agent_server_circleci_mcp_no_auth`  
**File:** `agent_server/circleci_mcp_no_auth.yaml`  
**Rules:** AGSRV-006  
**Severities:** critical  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The GitHub advisory GHSA-xv5j-cwgj-22r4 was read through the GitHub advisory API on 2026-12-14: CVE-2026-95858, severity critical, published 2026-12-11, package `@circleci/mcp-server-circleci`, vulnerable range `>= 0.16.1, <= 0.19.1`, first patched version 0.19.2, fixed in PR 185. The package README and the files `src/index.ts`, `src/transports/unified.ts`, `src/lib/auth/extractToken.ts` and `src/lib/auth/networkExposure.ts` were read from the default branch as raw text. **Not verified, and therefore not assumed:** a package version in the repo; the rule does not read one.

---

## What this policy covers

**AGSRV-006** reads Docker Compose services (including `env_file`), Kubernetes containers, Dockerfiles, shell scripts, Makefiles and `.env` files that name the CircleCI MCP server.

---

## Rule-by-rule defense

### AGSRV-006 — CircleCI MCP Server Runs on the Remote Transport With Request Tokens Off and a Non-Loopback Bind (Severity: critical, Confidence: 0.6, Fix type: config)

**What we detect:** `repo_circleci_mcp_remote_without_auth`, backed by `ProjectConfigFacts.CircleCIMCPNoAuth`. The file runs `circleci/mcp-server-circleci` or `@circleci/mcp-server-circleci`; sets `start` to `remote`; sets `REQUIRE_REQUEST_TOKEN` to `false`; and leaves `MCP_BIND_HOST` unset, or sets it to `0.0.0.0` or another address that is not loopback. The names and values match the package source: `process.env.start === 'remote'`, `process.env.REQUIRE_REQUEST_TOKEN !== 'false'` (auth is off for the exact string `false`), `process.env.MCP_BIND_HOST || '0.0.0.0'`, and a loopback test of `localhost`, `::1` and 127.0.0.0/8. A compose service whose ports are all published on loopback is silent. A `.env` file is read when a compose file, Dockerfile or script in its folder names the package. Each `docker run` command in a script is judged on its own.

**Why it is flaggable.** The advisory says the shared-token mode (`REQUIRE_REQUEST_TOKEN=false`) is safe when the port can be reached from a trusted network alone, that "nothing enforced that", that the transport "defaults to binding 0.0.0.0", and that the Host and Origin check "validates headers that a non-browser client fully controls". A network-adjacent attacker can invoke tools including `run_pipeline`, "which accepts arbitrary pipeline YAML", with the server's CircleCI token, "yielding code execution in the org's CI with access to its secrets and OIDC identity". Version 0.19.2 "refuses to start when REQUIRE_REQUEST_TOKEN=false and the bind address is non-loopback", and `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` is the opt-in for a network that is restricted to trusted hosts. The README states that with request tokens off "the server refuses to start" on a non-loopback bind unless that variable is set, and that the Host and Origin check "is not an access control".

**Why the check stays useful after the upgrade.** A file that sets the acknowledgement variable is still reported: the variable does not add authentication, so any peer that can reach the port acts as the server's token identity. The fix in 0.19.2 turns an unsafe default into a startup refusal; it does not change the risk of an explicit opt-in.

**Real-world consequence:** Code execution in the organization's CI, with its secrets, from any host that can route to the port.

**Why severity is critical:** The advisory rates it critical and the consequence is code execution in CI without a credential.

**Fix type — config:** set `REQUIRE_REQUEST_TOKEN=true`, or restrict the bind and put an authenticating proxy in front.

**Confidence 0.6:** A Kubernetes Service, an Ingress, a firewall or a private network is not seen, so a container on a trusted network still matches. Values that come from a variable with no default, a secret store or another file are not judged. The package is deprecated in favor of a hosted server per its README, which narrows how many repos run it.

**Affected and fixed check, run on 2026-12-14:** The README of the package at commit e213a5ac8c (2026-08-04, before the fix) and at commit 1b31294826 (2026-08-05, the fix) were turned into scripts from their `docker run` examples. The per-user examples (`REQUIRE_REQUEST_TOKEN=true`) are silent in both. The shared-token example fires in both: before the fix it has no acknowledgement variable, after the fix it adds `MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true`, which the rule treats as exposed. The rule cannot separate the two versions of that example, by design. 20 unit cases cover compose (bind unset, 0.0.0.0, the acknowledgement variable, loopback bind, loopback publish, tokens on, default, stdio, another image, `env_file`), Dockerfile `ENV`, script env prefixes, two commands in one script, comments, Kubernetes and `.env`.

**Field check, run on 2026-12-14:** `modelcontextprotocol/servers` (12 s) and `exa-labs/exa-mcp-server` (3 s) from a local cache: 0 hits. No cached repo runs the CircleCI server. No precision is measured.

---

## What this policy does not cover

- A package version, or a vulnerable version with request tokens on.
- Other MCP servers with an auth switch.
- A Kubernetes Service or Ingress.
- Values built at run time.

---

## Recommendations beyond the fix

1. Move to the hosted CircleCI MCP server that the README points to.
2. Keep the server-held token off any network that untrusted hosts can reach.

---

## Sources

- GitHub advisory GHSA-xv5j-cwgj-22r4 (CVE-2026-95858), published 2026-12-11. https://github.com/advisories/GHSA-xv5j-cwgj-22r4 Retrieved 2026-12-14.
- CircleCI-Public/mcp-server-circleci, README, `src/index.ts`, `src/transports/unified.ts`, `src/lib/auth/networkExposure.ts`, `src/lib/auth/extractToken.ts`. https://github.com/CircleCI-Public/mcp-server-circleci Retrieved 2026-12-14.
