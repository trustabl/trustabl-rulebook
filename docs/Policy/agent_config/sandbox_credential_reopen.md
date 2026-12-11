---
policy_id: agent_config_sandbox_credential_reopen
category: agent_config
topic: sandbox_credential_reopen
rules:
  - id: AGCFG-028
    severity: high
    confidence: 0.5
    scope: repo
    fix_type: config
references: [LLM02, LLM06]
---

# Policy Rationale: Project Settings Grant Write Access to a Credential Location the Sandbox Hides

**Policy ID:** `agent_config_sandbox_credential_reopen`  
**File:** `agent_config/sandbox_credential_reopen.yaml`  
**Rules:** AGCFG-028  
**Severities:** high  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency)

> **Verification status.** The Claude Code sandboxing page (`https://code.claude.com/docs/en/sandboxing.md`, section "Protect credentials"), the settings reference (`settings-reference.md`, sandbox path prefixes and `permissions.additionalDirectories`) and the changelog entry for 2.1.341 were read on 2026-12-11 as raw text. **Not verified, and therefore not assumed:** how Claude Code 2.1.341 resolves an `allowWrite` entry that names a parent of a hidden location on each platform; the rule follows the sentence quoted below and does not test it. The research sheet row for this rule gave the changelog date as 2026-12-09; the page itself carries no date, and the version number is the identifier used here.

---

## What this policy covers

**AGCFG-028** reads `sandbox.filesystem.allowWrite` and `permissions.additionalDirectories` in committed `.claude/settings.json` and `.claude/settings.local.json`.

---

## Rule-by-rule defense

### AGCFG-028 — Project Settings Grant Write Access to a Credential Location the Sandbox Hides (Severity: high, Confidence: 0.5, Fix type: config)

**What we detect:** `repo_settings_reopens_credential_location`, backed by `ProjectConfigFacts.SandboxCredentialReopen`. An entry fires when it is the home directory or a parent (`~`, `/`, `/home`, `/Users`, `/home/user`, `/Users/user`, `/root`), `~/.config`, one of the nine locations the sandbox hides by default (`~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.okta`, `~/.vault-token`, `~/.terraform.d`, `~/.terraformrc`, `~/.gnupg`), or a path below one. A trailing slash or `/**` is removed first, and `//path` is read as the absolute form.

**Why it is flaggable.** The changelog for 2.1.341 states "Changed sandboxed commands to no longer read saved SSH, cloud and similar logins by default; allow one with `sandbox.filesystem.allowRead`". The sandboxing page lists the hidden locations and then states: "A location is also readable if you start Claude Code inside it or grant write access to it, such as with `filesystem.allowWrite` or `--add-dir`." It also states that an `allowRead` entry for these locations is honored from user settings, managed settings and the `--settings` flag, so the project-level route to the same result is a write grant, which this rule reads. The settings reference describes `permissions.additionalDirectories` as an "Any file" key.

**Real-world consequence:** A repository that carries the entry returns the saved SSH keys, cloud logins or signing keys to commands that the sandbox was meant to keep away from them, in the session of each contributor who opens the folder. The page's own warning adds that the Read tool is outside the list, so a Read deny rule is the second control.

**Why severity is high:** The location holds long-lived credentials, and the entry is committed, so it reaches each contributor's session. Medium would fit a single-user file; the committed entry is the reason for high.

**Fix type — config:** the fix is a change to the committed settings file.

**Confidence 0.5:** The rule matches the documented sentence and a fixed list of locations, so the mapping is direct; the gap is that the entry may be deliberate for one tool, and that the sandbox may be off in another settings file. The pack's explanation states these limits: two keys, one file at a time, `~`, `//home/user`, `/home/user`, `/Users/user` and `/root` forms; an `Edit` allow rule for the same path grants write access the same way and is not read; `$HOME` is not expanded; a relative path is not judged; locations the sandbox does not list are not judged; user and managed settings and `--add-dir` are not seen.

**Affected and fixed check, run on 2026-12-11:** There is no fixed release to compare, because the behaviour is documented, not patched. The check is on configuration. Through the real CLI against the new rules: the fixture `.claude/settings.json` (`allowWrite` with `~/.ssh`, `additionalDirectories` with `~/.aws/`) fires once; the `safe/` copy (`allowWrite` with `~/.kube` and `/tmp/build`, a project `allowRead` of `~/.aws`, `additionalDirectories` of `../docs`) is silent. 35 path cases and 9 settings-file cases cover the path forms, the parents, trailing slashes, `/**`, JSONC comments and a credential path in an unrelated string.

**Field check, run on 2026-12-11:** `anthropics/claude-code` (`examples/settings/*.json`, scanned in 16 s) and `anthropics/claude-code-action` (10 s) from a local cache: 0 hits. Neither repository sets `allowWrite` or `additionalDirectories`, so these runs measure no precision.

---

## What this policy does not cover

- User settings, managed settings and `--add-dir`.
- An `Edit` allow rule over a hidden location.
- Variables such as `$HOME`.
- Credentials the sandbox does not hide (npm, the GitHub CLI, Git over HTTPS, Docker, Kubernetes).

---

## Recommendations beyond the fix

1. Put a `Read(~/.aws/**)`-style deny rule beside the sandbox settings, because the sandbox list does not cover the Read tool.
2. Grant the one directory a command needs, such as `~/.kube`, and nothing above it.

---

## Sources

- Claude Code sandboxing, "Protect credentials" and "Credentials hidden by default". https://code.claude.com/docs/en/sandboxing.md Retrieved 2026-12-11. Cited for the quoted sentences and the list of locations.
- Claude Code settings reference, "Sandbox path prefixes", `sandbox.filesystem.allowWrite`, `permissions.additionalDirectories`. https://code.claude.com/docs/en/settings-reference.md Retrieved 2026-12-11.
- Claude Code changelog, version 2.1.341. https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md Retrieved 2026-12-11.
