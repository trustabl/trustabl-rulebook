---
policy_id: agent_server_aio_sandbox_published
category: agent_server
topic: aio_sandbox_published
rules:
  - id: AGSRV-005
    severity: high
    confidence: 0.5
    scope: repo
    fix_type: code
references: [LLM06]
---

# Policy Rationale: AIO Sandbox Container Publishes Port 8080 on All Host Interfaces

**Policy ID:** `agent_server_aio_sandbox_published`  
**File:** `agent_server/aio_sandbox_published.yaml`  
**Rules:** AGSRV-005  
**Severities:** high  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency)

> **Verification status.** The VulnCheck advisory text (as mirrored by the GitHub advisory GHSA-phf3-hfc9-3jh6, published 2026-12-08, CVE-2026-147579, unreviewed, CVSS 4.0 9.3) and the project README (`agent-infra/sandbox`, `main`) were read on 2026-12-11 as raw text. **Not verified, and therefore not assumed:** the nginx rule itself (the image was not run); a fixed release (the advisory names none, and the vendor issue `agent-infra/sandbox#261` was opened on 2026-12-08); whether tags above 1.11.0 are affected.

---

## What this policy covers

**AGSRV-005** reads Docker Compose services and `docker run` commands that run the AIO Sandbox image.

---

## Rule-by-rule defense

### AGSRV-005 — AIO Sandbox Container Publishes Port 8080 on All Host Interfaces (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** `repo_aio_sandbox_published_on_all_hosts`, backed by `ProjectConfigFacts.AIOSandboxPublished`. A compose service whose image is `ghcr.io/agent-infra/sandbox` or an `all-in-one-sandbox` image, or a `docker run` command in a Dockerfile, shell script or Makefile that names such an image, publishes container port 8080 with no loopback host address (`8080:8080`, `0.0.0.0:8080:8080`, a bare `8080`, or the long form with `target: 8080`).

**Why it is flaggable.** The advisory states that AIO Sandbox through 1.11.0 "contains an authentication bypass vulnerability that allows unauthenticated remote attackers to skip API-key checks because the nginx static-file exemption regex matches $request_uri including the query string", and that attackers "can append ?x=.json to protected GET endpoints like /v1/file/download and /v1/shell/ws to read arbitrary files and obtain a gem user shell with passwordless sudo to root". The README binds its own examples to `127.0.0.1` and says why: "the sandbox listens on `0.0.0.0` inside the container". With the port on all host interfaces, the API-key gateway is the sole guard, and the advisory describes a way around it.

**Real-world consequence:** Any machine that can reach the published port can read files and open a shell as root inside the sandbox container, and read what is mounted into it.

**Why severity is high:** The advisory rates the flaw critical and the result is a root shell in a container that is built to run model-written code; high rather than critical, because the rule judges the publish address and the container boundary is outside the file.

**Fix type — code:** the fix is a change to the committed source or deployment file.

**Confidence 0.5:** The rule reads the publish address, which is the part the repository controls. The pack's explanation states these limits: an image built locally or renamed is not judged; container port 8080 is the one port read; a host network mode, a Kubernetes Service, an Ingress and a variable host address are not judged; a service with an API key still matches, because the advisory describes a bypass of the key; firewalls outside the repo are not seen; no fixed release exists to exempt.

**Affected and fixed check, run on 2026-12-11:** No fixed release exists, so the comparison is between the publish addresses. Through the real CLI: the fixture compose file (`8080:8080`, API key set) fires once; the `safe/` copy (`127.0.0.1:8080:8080`, the form in the project README) is silent. 11 unit cases cover compose short and long syntax, the mirror image, loopback, another container port, no ports, another image, and `docker run` lines (all interfaces, loopback, commented).

**Field check, run on 2026-12-11:** No cached repository mentions `agent-infra` in a compose file, Dockerfile or script (searched `~/fp-cache`), so this rule has no field check and its precision is not measured.

---

## What this policy does not cover

- Kubernetes manifests, Helm charts and cloud templates.
- Host network mode.
- Port 8080 mapped through a variable host address.

---

## Recommendations beyond the fix

1. Publish on loopback and put an authenticating reverse proxy in front for remote access, as the README advises.
2. Rotate the API key and watch the vendor issue for a fixed tag.

---

## Sources

- GitHub advisory GHSA-phf3-hfc9-3jh6 (CVE-2026-147579), published 2026-12-08. https://github.com/advisories/GHSA-phf3-hfc9-3jh6 Retrieved 2026-12-11. Cited for the quoted statements; it names VulnCheck as the source.
- `agent-infra/sandbox` README, Docker examples. https://github.com/agent-infra/sandbox Retrieved 2026-12-11. Cited for the loopback publish address and the container bind.
