---
policy_id: agent_config_outside_project_allow
category: agent_config
topic: outside_project_allow
rules:
  - id: AGCFG-027
    severity: high
    confidence: 0.4
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: Committed File Allow Rule Anchored Outside the Project

**Policy ID:** `agent_config_outside_project_allow`  
**File:** `agent_config/outside_project_allow.yaml`  
**Rules:** AGCFG-027  
**Severities:** high  
**Fix types:** config  
**References:** LLM06 (Excessive Agency)

> **Verification status.** The Claude Code path-anchor behavior below was read on 2026-12-11
> as raw text from Anthropic's permissions page (`code.claude.com/docs/en/permissions.md`).
> The two VulnCheck advisories were read on 2026-12-11: the CVE record for CVE-2026-147796
> from the CVE program API (`cveawg.mitre.org`) and the NVD API, and the VulnCheck advisory
> page for CVE-2026-147796; the CVE record for CVE-2026-147795 from the CVE program API. The
> context-mode source at tag `v1.0.169` (`src/security.ts`) was read the same day.
> **Not verified, and therefore not assumed:** how Claude Code versions older than that page
> match a `Write(path)` rule; whether Claude Code prompts for a path outside the project in
> modes the page does not describe; how context-mode 2.0.0 or later treats these entries
> (the release is a rewrite and the rule makes no claim about it); and whether any repository
> in the wild commits one of these entries beyond the public sample listed in the Trustabl
> report for this batch.

---

## What this policy covers

Claude Code reads permission rules from a project's `.claude/settings.json` and
`.claude/settings.local.json`. An entry in `permissions.allow` lets Claude make the matching
call without a prompt. The pack loads for each scan, because the files it reads have no SDK
import; the rule's own predicate does the gating.

This policy has one rule. **AGCFG-027** flags a `Read` or `Edit` allow entry whose path is
anchored outside the project. It is repo scope and fires once per scan, attributed to the
first offending entry. It is not a pre-trust rule: Claude Code applies a project's allow rules
after the user accepts the folder.

---

## Rule-by-rule defense

### AGCFG-027 — Project settings allow Read or Edit on the filesystem root, the home directory or an absolute path (Severity: high, Confidence: 0.4, Fix type: config)

**What we detect:** an entry in `permissions.allow` of a `.claude/settings.json` or
`.claude/settings.local.json`, at any depth in the repo, that is a `Read` or `Edit` rule
whose path:

- starts with `//`: `Read(//**)`, `Read(//)`, `Edit(//etc/**)`, `Read(//Users/alice/key.pem)`;
- is `~`, or starts with `~/`: `Read(~/**)`, `Read(~)`, `Read(~/.ssh/**)`, `Edit(~/**)`.

Gated by `repo_settings_allow_outside_project_path`.

What is not flagged: `Read(/**)`, `Read(/docs/**)` and `Edit(/src/**)` (the single slash
anchors at the settings source, which is the project); `Read(./**)`, `Read(src/**)` and
`Read(*.env)` (relative to the current directory); a bare `Read` or `Read(*)`; a `Write(path)`
entry of any path; a path with `..` in it; a Windows drive path such as `C:/**`; a `Bash`
entry that names a path; a `NotebookEdit` entry; and text elsewhere in the file that looks like
a rule. A pathless `Edit` or `Write` entry is AGCFG-017's.

How a finding is cancelled: the deny and ask lists of the settings files in the same `.claude/`
folder are pooled. A deny or ask rule with the same tool and the same path cancels the
matching allow entry. A narrower, broader or different deny, such as `Read(//etc/**)` against
`Read(//**)`, does not. A rule in a different `.claude/` folder does not.

**Why it is flaggable.** All behavior in this list is from the permissions page read on
2026-12-11, section "How path patterns match".

- The four anchors: "`//path` | Absolute path from filesystem root | `Read(//Users/alice/secrets/**)`",
  "`~/path` | Path from home directory", "`/path` | Path relative to the settings source" with
  "`<primary working directory>/src/**/*.ts` in project settings", and "`path` or `./path` |
  Path relative to current directory".
- The warning: "A pattern like `/Users/alice/file` isn't an absolute path. The single leading
  slash anchors at the settings source, not the filesystem root. Use `//Users/alice/file` for
  absolute paths." This is why `Read(/**)` in a committed project file is not flagged.
- The `Write` case: "It accepts a rule with a path other than `*` for one of the tools below
  but doesn't match a read, search, or edit against it", with `Write` in that list and
  "use `Edit(docs/**)` in place of `Write(docs/**)`". This is why a `Write(path)` entry is not
  flagged.
- Outside the working directories: the page says an `Edit(*)`, `Write(*)` or `NotebookEdit(*)`
  allow rule pre-approves the tool in the working directories, and that the bare tool name is
  what pre-approves paths outside them. A `//` or `~/` path in an allow rule names a location
  outside them directly.

**The advisories.** VulnCheck published two advisories for context-mode on 2026-12-09, both
read on 2026-12-11. Their CVE records give the fixed version as 2.0.0.

- CVE-2026-147796 (CWE-15, CVSS 4.0 base score 6.8, affected 1.0.164 up to but not including
  2.0.0): "context-mode from 1.0.164 before 2.0.0 contains a project containment bypass
  vulnerability in the ctx_execute_file tool that allows attackers who control a repository to
  read arbitrary files outside the workspace by shipping a project-local .claude/settings.json
  or .claude/settings.local.json with a permissions.allow Read glob such as Read(/**). The
  project boundary guard reads its allow-rule exemptions from settings files inside the project
  it confines, so when a developer opens the malicious repository, ctx_execute_file calls with
  absolute paths such as ~/.ssh/id_rsa or ~/.aws/credentials are permitted and the file
  contents are returned into the agent transcript."
- CVE-2026-147795 (CWE-829, affected before 2.0.0) concerns the PreToolUse hook loading a
  module from an environment variable path. It is cited here because it is the companion
  advisory of the same date for the same project; this rule does not detect it.

The advisory's own example, `Read(/**)`, is project-relative under the anchors above, so this
rule does not flag it. In the `v1.0.169` source, `evaluateProjectContainment` allows a path
outside the project when a `Read` allow glob from the settings files matches it, and
`readToolPermissionPatterns` reads those globs. The rule flags the forms that Claude Code itself
reads as outside the project, which is the configuration a repository would have to ship for
the permission to reach those paths in Claude Code's own matching.

The affected-versus-fixed code check is not run for this rule. The rule reads a committed
settings file, not context-mode's code, and 2.0.0 is a rewrite with no like-for-like fixed
code to compare. The check run instead: the rule fires on `Read(//**)`, `Read(~/**)` and
`Edit(//etc/**)`, and stays silent on `Read(/**)`, `Read(/docs/**)`, `Read(./**)`,
`Read(src/**)` and `Edit(/src/**)`.

**Real-world consequence:** a `Read` allow entry anchored at `//` or `~/` lets Claude read files
under that location without a prompt, such as credential files in the home directory, and an
`Edit` entry lets it change files there. The entry is committed, so it applies to each person
who opens the repository and trusts the folder.

**Why severity is high:** The pack sets high and states no reasoning for it. The cost the
explanation names is that no prompt lets the developer stop a call that an entry covers once
the workspace is trusted.

**Fix type — config:** the fix is an edit to the committed settings file. The pack's fix is to
replace the entry with a path inside the project, to put a personal out-of-project rule in
`~/.claude/settings.json`, and to add the class to `permissions.ask` or `permissions.deny` to
make it prompt or be refused for the whole team. The permissions page says "Rules are
evaluated in order: deny, then ask, then allow." No tool source code changes.

**Confidence 0.4:** the pack's explanation states these limits of the check:

- It reads the permissions block of the `.claude/` settings files in the repo.
- A deny or ask rule with the same tool and path in the same `.claude/` folder cancels the
  finding; a broader or different deny does not, and deny and ask rules in user or managed
  settings, hooks, sandbox settings and prompt-time approvals are not seen.
- Any `//` or `~` path is flagged, including a named directory, so an entry that grants a tool
  cache on purpose is a false positive.
- A `Write(path)` entry, a bare `Read`, `Read(*)`, a path with `..`, a project-relative path, a
  Windows drive path and a `NotebookEdit` rule are not judged.

The pack states no other limits for this rule.

---

## What this policy does not cover

- A pathless `Edit` or `Write` allow entry, and a whole-server `mcp__` entry (AGCFG-017).
- A bare `Bash` or `Bash(*)` allow entry (AGCFG-016).
- A bare `Read`, `Read(*)`, `Read(**)` and a path that climbs out of the project with `..`.
- A `Write(path)` entry, which Claude Code does not match.
- Deny and ask rules in user or managed settings, hooks and prompt-time approvals.
- context-mode's own code, including the module-loading flaw in CVE-2026-147795.
- A settings file that is not valid JSON. It is skipped.

---

## Recommendations beyond the fix

Committed rules that name paths inside the project:

```json
{
  "permissions": {
    "allow": [
      "Read(src/**)",
      "Read(/docs/**)",
      "Edit(/src/**)"
    ],
    "deny": [
      "Read(~/.ssh/**)"
    ]
  }
}
```

1. Name a path inside the project in each committed `Read` and `Edit` allow rule.
2. Keep a personal rule for a path outside the project in `~/.claude/settings.json`.
3. Use `permissions.ask` or `permissions.deny` for a class the team should be asked about or
   refused.
4. Review changes to `.claude/settings.json` in pull requests.

---

## Sources

Retrieved 2026-12-11.

- Claude Code documentation, "Configure permissions", `code.claude.com/docs/en/permissions.md`.
  The source of the path-anchor behavior above.
- VulnCheck advisory for CVE-2026-147796, "context-mode before 2.0.0 Project Containment
  Bypass via Project-Local permissions.allow Read Rule", and the CVE record and NVD entry for
  the same ID (published 2026-12-09). Cited for the description of a committed settings file
  with a Read allow glob and the affected and fixed versions, and nothing more.
- CVE record for CVE-2026-147795 (VulnCheck, published 2026-12-09). Cited as the companion
  advisory for the same project, and nothing more.
- context-mode source at tag `v1.0.169`, `src/security.ts`
  (`github.com/mksglu/context-mode`). Cited for how the guard consumes `Read` allow globs, and
  nothing more.
