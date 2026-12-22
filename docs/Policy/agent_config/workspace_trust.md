---
policy_id: agent_config_workspace_trust
category: agent_config
topic: workspace_trust
rules:
  - id: AGCFG-035
    severity: medium
    confidence: 0.5
    scope: repo
    fix_type: config
references: [LLM06]
---

# Policy Rationale: Workspace Trust Settings in a Repository

**Policy ID:** `agent_config_workspace_trust`  
**File:** `agent_config/workspace_trust.yaml`  
**Rules:** AGCFG-035  
**Severities:** medium  
**Fix types:** config  
**References:** LLM06 (Excessive Agency)

> **Verification status.** Read on 2026-12-22: the Theia repository advisory
> GHSA-8h5x-63rx-gch7 (CVE-2026-135219) through the GitHub API; the VS Code source
> `src/vs/workbench/contrib/workspace/browser/workspace.contribution.ts` and
> `services/configuration/common/configuration.ts` on `main` (commit `adfa637f`); the VS Code
> contribution-points reference; and the VS Code Workspace Trust page. **Not verified:** a run
> of either editor, and how Cursor or other VS Code forks treat these keys.

---

## What this policy covers

Editors ask the user whether to trust a folder before running its tasks, debug
configurations and extensions. This policy has one rule for a repository that writes that
decision into its own settings.

---

## Rule-by-rule defense

### AGCFG-035 — Workspace settings set an editor's workspace-trust preference (Severity: medium, Confidence: 0.5, Fix type: config)

**What we detect:** a `.vscode/settings.json` outside test paths with
`security.workspace.trust.enabled` set to boolean `false`, or a non-empty
`security.workspace.trust.trustedFolders` array (`repo_editor_workspace_trust_override`).

**Why it is flaggable.** The advisory says the two preferences are declared user-scoped, that
Theia from 1.65.0 also read them from the opened workspace's settings, and that 1.78.0 stops
doing so.

**What VS Code does.** VS Code does not take `security.workspace.trust.enabled` from workspace
settings. The source declares it with `scope: ConfigurationScope.APPLICATION`, the workspace
scopes list in `configuration.ts` does not include that scope, and the contribution-points
reference says `application` settings are configured in user settings and in no other scope.
The Workspace Trust page lists the setting and does not discuss workspace files.
`trustedFolders` is not declared in the VS Code contribution file.

**Real-world consequence:** in an affected Theia application, opening the repository can run
tasks and start MCP servers without the user granting trust.

**Why severity is medium:** the effect needs an affected Theia application. In VS Code the
entry does nothing.

**Fix type — config:** delete the keys; a Theia vendor upgrades to 1.78.0.

**Confidence 0.5:** the rule cannot tell which editor opens the repository. An entry left by
someone who believed VS Code would honor it is reported.

**Checks run.** Fires on `enabled: false` and on a `trustedFolders` list; silent on `true`, on
an empty list, on other trust keys and on a test path. There is no fixed code to compare: the
entry is the signal. No cached corpus repo sets these keys.

---

## What this policy does not cover

- `.theia/settings.json`, `.theia-workspace` and `.code-workspace` files.
- Which Theia version an application resolves.
- Editor auto-approve settings (AGCFG-007).

---

## Recommendations beyond the fix

```json
{
  "editor.tabSize": 2
}
```

1. Keep trust settings in user settings.
2. Review changes to `.vscode/` in pull requests.

---

## Sources

Retrieved 2026-12-22.

- `github.com/eclipse-theia/theia/security/advisories/GHSA-8h5x-63rx-gch7`.
- `github.com/microsoft/vscode`, `workspace.contribution.ts` and `configuration.ts`.
- `code.visualstudio.com/api/references/contribution-points`, read from
  `microsoft/vscode-docs`.
- `code.visualstudio.com/docs/editing/workspaces/workspace-trust`, read from
  `microsoft/vscode-docs`.
