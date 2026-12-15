---
policy_id: agent_server_vite_dev_server_exposed
category: agent_server
topic: vite_dev_server_exposed
rules:
  - id: AGSRV-007
    severity: critical
    confidence: 0.6
    scope: repo
    fix_type: config
references: [LLM06, LLM02]
---

# Policy Rationale: Vite Dev Server on All Interfaces in a Coding-Agent Workspace, on an Affected Vite Version

**Policy ID:** `agent_server_vite_dev_server_exposed`  
**File:** `agent_server/vite_dev_server_exposed.yaml`  
**Rules:** AGSRV-007  
**Severities:** critical  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM06 (Excessive Agency), LLM02 (Sensitive Information Disclosure)

> **Verification status.** The GitHub advisory page GHSA-p4f5-76q4-ffq7 was read on 2026-12-15: "Remote code execution using `__vite-browser-external` virtual module", critical, CVSS 9.1, published 2026-11-10; npm `vite` affected `>= 4.0.0, <= 6.4.5`, `>= 7.0.0, <= 7.3.7`, `>= 8.0.0, <= 8.1.6`, `>= 8.2.0, <= 8.2.4`, `>= 8.3.0, <= 8.3.6`, patched 6.4.6, 7.3.8, 8.1.7, 8.2.5, 8.3.7; `vite-plus` affected `<= 1.5.0`, patched 1.5.1. The NVD API returns CVE-2026-140097 for the same ranges (CWE-116, published 2026-11-30, CVSS 3.1 9.8 from NVD) and lists the CVE in the CISA Known Exploited Vulnerabilities catalog from 2026-12-11. The Lupovis post of 2026-12-13 names the same CVE and the same ranges. The `gh` client was not available, so the advisory's `cve_id` field was not read from GitHub; the id comes from NVD and the Lupovis post. **Not verified, and therefore not assumed:** the rest of the Lupovis post (detection rules and indicators) was not read, and no exploit was run.

---

## What this policy covers

**AGSRV-007** reads package.json scripts, Dockerfiles, Makefiles, shell scripts, devcontainer.json commands and vite.config files that start the dev server on all interfaces, the repo's agent config files, and the lockfiles (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock).

---

## Rule-by-rule defense

### AGSRV-007 — Vite Dev Server Is Exposed on All Interfaces in a Coding-Agent Workspace and the Lockfile Resolves an Affected Vite Version (Severity: critical, Confidence: 0.6, Fix type: config)

**What we detect:** `repo_vite_dev_server_exposed_affected_version`, backed by `ProjectConfigFacts.ViteExposedAffected`. Three facts hold together. First, the repo holds coding-agent config: a `.claude`, `.codex` or `.gemini` folder, or an `AGENTS.md`, `CLAUDE.md` or `GEMINI.md` file. Second, a committed file starts the dev server on all interfaces: `vite` (or `vite dev`, `vite serve`) with `--host` and no value, or a value that is not `localhost`, `127.x` or `::1`; or `server.host` set to `true`, `"0.0.0.0"`, `"::"` or `"0"` in a vite.config file. Third, a lockfile resolves `vite` to a version in the advisory ranges, or `vite-plus` to 1.5.0 or earlier. A project with a lockfile in its own folder is judged by that lockfile alone; a lockfile above it is used when it has none.

**Why it is flaggable.** The advisory says the dev server's resolver plugin embeds module ids derived from the URL "without escaping", which lets an attacker add a file outside the project to the `server.fs` allow list and reach `eval` through `new Worker` and `import.meta.glob`, and that the apps affected are those that "explicitly expose the Vite dev server to the network (using --host or server.host config option)" are affected. The affected-or-fixed question is a version question, which a lockfile answers. The agent-config gate follows the incident report: Lupovis describes an implant that reads `~/.claude/.credentials.json`, `~/.claude.json`, the macOS Keychain item "Claude Code-credentials" and `~/.codex/auth.json` from a dev server reached this way. A developer who runs a coding agent on the machine keeps those files on it.

**Real-world consequence:** Unauthenticated file read and code execution in the dev server process, which runs as the developer, with the coding agent's stored logins within reach.

**Why severity is critical:** The advisory rates it critical, the CVE is in the CISA exploited list, and a published campaign targets agent credentials.

**Fix type — config:** upgrade vite to a fixed version and commit the lockfile; bind the server to loopback meanwhile.

**Confidence 0.6:** The three facts are read from committed files, and each is a documented condition. What is not seen: whether the machine is reachable from an untrusted network (a laptop behind a firewall still matches), a host passed through a variable, a CI step or compose command that starts the server, and the `vp` command of vite-plus.

**Affected and fixed check, run on 2026-12-15:** the fixture holds a `package.json` with `vite --host`, a `package-lock.json` resolving vite 5.4.0, and a `CLAUDE.md`; it fires. The `safe/` folder has the same script with its own lockfile at vite 6.4.6; it is silent. The unit cases cover each range boundary (4.0.0, 6.4.5, 6.4.6, 7.0.0, 7.3.7, 7.3.8, 8.0.0, 8.1.6, 8.1.7, 8.2.0, 8.2.4, 8.2.5, 8.3.0, 8.3.6, 8.3.7, 8.4.0), vite-plus 1.5.0 and 1.5.1, the three lockfile formats (pnpm v9 and the older key form, yarn classic and Berry, npm v1 and v3), `--host` forms, `vite build` and `vite preview`, vitest, a commented config, a devcontainer command, a nested project with its own lockfile, and the repo with no agent config. 28 checks.

**Field check, run on 2026-12-15:** `google/adk-samples` (69 s), `anthropics/claude-code` (8 s) and `modelscope/FunASR` (96 s) from a local cache: 0 hits. `rocketride-org/rocketride-server` ran past two minutes and was skipped. No precision is measured.

---

## What this policy does not cover

- A dev server reached through a CI step, a compose file, or a script that passes `--host` through another script.
- `vite preview`, which is not the dev server.
- A range in package.json with no lockfile.
- A devcontainer `forwardPorts` entry, which forwards a loopback server and does not expose it.
- Other bundlers and other dev servers.

---

## Recommendations beyond the fix

1. Rotate the agent logins on a machine that ran an affected, exposed dev server.
2. Run dev servers in a container or remote workspace with no agent credentials mounted.

---

## Sources

- GitHub advisory GHSA-p4f5-76q4-ffq7. https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7 Retrieved 2026-12-15.
- NVD, CVE-2026-140097, via the NVD CVE API 2.0. https://nvd.nist.gov/vuln/detail/CVE-2026-140097 Retrieved 2026-12-15.
- Lupovis, "A second Vite backdoor: _sw_rpc hides an RPC endpoint inside dev servers and steals Claude Code, Codex and Antigravity logins", 2026-12-13. https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity Retrieved 2026-12-15.
