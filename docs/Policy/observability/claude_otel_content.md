---
policy_id: observability_claude_otel_content
category: observability
topic: claude_otel_content
rules:
  - id: OBS-018
    severity: medium
    confidence: 0.5
    scope: repo
    fix_type: config
references: [LLM02]
---

# Policy Rationale: Claude Code Run With OpenTelemetry Content Capture On in CI or in Agent SDK Options

**Policy ID:** `observability_claude_otel_content`  
**File:** `observability/claude_otel_content.yaml`  
**Rules:** OBS-018  
**Severities:** medium  
**Fix types:** config  
**References:** OWASP LLM Top 10:2025 — LLM02 (Sensitive Information Disclosure)

> **Verification status.** The Claude Code monitoring page (`https://code.claude.com/docs/en/monitoring-usage.md`) and the Claude Code CHANGELOG (entry 2.1.346) were read on 2026-12-14 as raw text. **Not verified, and therefore not assumed:** where a collector sits, and whether the team approved the capture.

---

## What this policy covers

**OBS-018** reads GitHub Actions workflow steps and Python, TypeScript and JavaScript files. **OBS-003** reads tracing libraries in application code and uses other variable names (`OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`, `TRACELOOP_TRACE_CONTENT`, the Langfuse capture variables), so the two do not read the same setting.

---

## Rule-by-rule defense

### OBS-018 — Claude Code Run in CI or Through the Agent SDK Sends Prompts, Tool Content or API Bodies to an OTLP Endpoint (Severity: medium, Confidence: 0.5, Fix type: config)

**What we detect:** `repo_claude_otel_content_capture`, backed by `ProjectConfigFacts.ClaudeOtelContentCapture`. Workflow: a step that runs `anthropics/claude-code-action`, its base action or `claude`, where the merged env (workflow, job, step, the `claude_env` input, assignments in the step's script and in an earlier step that writes `GITHUB_ENV`) sets one of `OTEL_LOG_USER_PROMPTS`, `OTEL_LOG_SYSTEM_PROMPTS`, `OTEL_LOG_TOOL_DETAILS`, `OTEL_LOG_TOOL_CONTENT`, `OTEL_LOG_RAW_API_BODIES` or `OTEL_LOG_ASSISTANT_RESPONSES` to `1` or `true`, names an OTLP exporter (an `OTEL_*_EXPORTER` of `otlp`, or an OTLP endpoint) and sets `CLAUDE_CODE_ENABLE_TELEMETRY` to a value other than `0` or `false`. SDK: a non-test Python, TypeScript or JavaScript file that imports the Claude Agent SDK and holds the content variable, an `env` mapping, an OTLP exporter and `CLAUDE_CODE_ENABLE_TELEMETRY` within 30 lines of each other. The assistant-response variable was added beyond the five the research row listed, because the page describes it as content capture.

**Why it is flaggable.** The monitoring page lists `OTEL_LOG_USER_PROMPTS` as "Enable logging of user prompt content (default: disabled)", `OTEL_LOG_TOOL_DETAILS` as logging of tool parameters including "Bash commands, MCP server and tool names, skill names" and tool input, `OTEL_LOG_TOOL_CONTENT` as logging of tool content in the `tool.output` span event, and `OTEL_LOG_RAW_API_BODIES` as emitting "the full Anthropic Messages API request and response JSON", which "can include the entire conversation history". The changelog for 2.1.346 reads: "Added `OTEL_LOG_SYSTEM_PROMPTS`, which puts custom and appended system prompts on OpenTelemetry trace spans in terminal and SDK sessions; off by default". The page says `CLAUDE_CODE_ENABLE_TELEMETRY` is required.

**Why project settings are not read.** The monitoring page says: "Claude Code ignores the OpenTelemetry exporter variables in a repository's `.claude/settings.json` and `.claude/settings.local.json`, so a repository can't use them to turn telemetry on, choose where it goes, or capture content." A step env or SDK options env is not covered by that statement, so those are the files and settings that are read.

**Real-world consequence:** In CI the prompt can hold issue or pull request text, and tool content can hold file contents and command output from the runner. The collector receives that text, and its retention and access rules are the ones that apply.

**Why severity is medium:** The capture is opt-in and sends text to a destination the team named; the harm is exposure of content to a store that may not be scoped for it.

**Fix type — config:** remove the content variables or limit them to approved ones.

**Confidence 0.5:** The collector can be inside the organization and approved. Values from repository variables, secrets or the runner image are not seen, and a value that is an expression is not read as true. A `process.env` or `os.environ` assignment in the parent process is not read as options env.

**Affected and fixed check, run on 2026-12-14:** No code release to compare; the check is on configuration. Through the real CLI: the corpus fixture workflow (a Claude Code action step with prompt and tool capture, an OTLP exporter and telemetry on) fires; the `safe/` copy (same step with no content variable) is silent. 11 workflow cases and 8 SDK cases cover content values, no exporter, a console exporter, telemetry off, an expression value, a step that is not Claude Code, an inline `claude -p` command, job-level env, a test path, a commented line, a missing SDK import and a parent-process assignment; a project settings file with the same variables yields nothing.

**Field check, run on 2026-12-14:** `anthropics/claude-code-action` (3 s) and `anthropics/claude-code` (7 s) from a local cache: 0 hits. No precision is measured.

---

## What this policy does not cover

- Content capture set in user or managed settings, or in the shell that starts Claude Code.
- Other agents' telemetry.
- What the collector does with the data.

---

## Recommendations beyond the fix

1. Send telemetry from CI to a collector the organization controls and set a retention limit.
2. Keep exporter variables in managed settings or the runner environment, not in the workflow file.

---

## Sources

- Claude Code monitoring. https://code.claude.com/docs/en/monitoring-usage.md Retrieved 2026-12-14.
- Claude Code CHANGELOG, 2.1.346. https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md Retrieved 2026-12-14.
