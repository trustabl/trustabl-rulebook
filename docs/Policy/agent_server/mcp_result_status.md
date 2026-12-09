---
policy_id: agent_server_mcp_result_status
category: agent_server
topic: mcp_result_status
rules:
  - id: MCP-230
    severity: medium
    confidence: 0.4
    scope: repo
    fix_type: code
references: [LLM05]
---

# Policy Rationale: MCP Tool-Result Error Status Dropped by an Adapter

**Policy ID:** `agent_server_mcp_result_status`  
**File:** `agent_server/mcp_result_status.yaml`  
**Rules:** MCP-230  
**Severities:** medium  
**Fix types:** code  
**References:** OWASP LLM Top 10:2025 — LLM05 (Improper Output Handling)

> **Verification status.** The arXiv paper 2612.10809, "When Failures Are Treated as Successes: A Contract-Guided Study of Agent Integrations", was read on 2026-12-09 as the arXiv abstract page and the arXiv HTML text (submitted 7 Dec 2026). The converters it cites were read at the commits it names: `microsoft/semantic-kernel` `ca40aa7`, `agno-agi/agno` `0019038`, `run-llama/llama_index` `d2ac544` and `microsoft/agent-framework` `2c49f50`. **Not verified, and therefore not assumed:** which released versions of those frameworks carry the converters; no fixed release of the Semantic Kernel converter exists to compare. The rule has the prefix of the `mcp` pack and sits in the `agent_server` pack, because the `mcp` pack loads when a tool is discovered and the adapters sit in code that registers none.

---

## What this policy covers

**MCP-230** reads Python, TypeScript and JavaScript functions that hold an MCP `CallToolResult`, return its content and do not name the error flag.

---

## Rule-by-rule defense

### MCP-230 — MCP Tool-Result Error Status Dropped by an Adapter (Severity: medium, Confidence: 0.4, Fix type: code)

**What we detect:** `repo_mcp_result_error_dropped`, backed by an `MCPCodeFact` of kind `result_error_dropped`. A name holds the result when a parameter is annotated with `CallToolResult`, or when it is assigned from a `call_tool` or `callTool` call. The function reads `.content` of that name inside a return statement, and its text outside comments contains neither `isError` nor `is_error` in any case.

**Why it is flaggable.** The abstract states that "when an agent framework converts a failed tool result between protocol and runtime formats, the converted object can keep its error text while the host framework treats the call as successful". The Semantic Kernel converter `_mcp_call_tool_result_to_kernel_contents(mcp_type: types.CallToolResult)` returns `list(chain(... mcp_type.content ...))` and names no error flag. The Agno function at its cited commit reads `result.is_error` before it reads the content. The paper is cited for the statement quoted above and the names of the frameworks, and nothing more.

**Real-world consequence:** a failed tool call reaches the model or the retry logic as a successful result, so the agent continues on a failure.

**Why severity is medium:** The pack sets medium and states no reasoning for it.

**Fix type — code:** the fix carries the flag into the value the adapter returns.

**Confidence 0.4:** the pack's explanation states these limits: one function at a time; a function that returns the result object whole, or prints or stores the content, is silent; a flag read in another function the adapter calls is judged as a drop, and so is a failure raised through another route; a Python file that imports `fastmcp` and calls `call_tool` without `raise_on_error=False` is silent for that call, because the fastmcp client raises `ToolError` on a failed tool by default; the pack makes no claim about released framework versions. Files under test paths are not judged.

**Affected and fixed check, run on 2026-12-09:** No fixed version of the paper's code was found, so the check uses the paper's own cited code. At the cited commits the rule fires on the Semantic Kernel converter (`python/semantic_kernel/connectors/mcp.py`, line 98) and is silent on the Agno function that reads `is_error` and on the LlamaIndex wrapper that returns the whole result. The Microsoft Agent Framework converter at `2c49f50` is silent, because it builds a list and returns that, not the content.

**Field check, run on 2026-12-09** (each scanned once, in the foreground, with a 2 minute cap, through a throwaway git copy of the new rules; not a random sample): `modelcontextprotocol/python-sdk` `77001c9` (20 hits on documentation and example clients that print the content, before the rule was narrowed to a function that returns it; 0 after), `PrefectHQ/fastmcp` `8202f04` 0, `sooperset/mcp-atlassian` `29518e3` 0, `openai/openai-agents-python` `6afdd47` 0, `zenml-io/kitaru` `3b789f1` 0, `yaalalabs/agent-kernel` `7c7e61e` 3 hits in a first version. The three hits (`examples/api/mcp/multi/client.py`, `examples/aws-containerized/mcp/multi/client.py` and `examples/k8s/openai-queue-mode/protocol_client.py`) were false positives: each calls `call_tool` on a `fastmcp` `Client`, whose `call_tool` has `raise_on_error=True` by default (`fastmcp_slim/fastmcp/client/mixins/tools.py`), so a failed tool raises `ToolError` before the content is read. The rule now skips that case; 0 hits after. **Precision is not measured beyond that.**

---

## What this policy does not cover

- Converters that return the whole result object.
- A flag read in another function.
- Frameworks in other languages.

---

## Recommendations beyond the fix

1. Add a test that converts a failed result and checks the host framework sees an error.
2. Keep the flag on the converted object.

---

## Sources

- arXiv 2612.10809, "When Failures Are Treated as Successes: A Contract-Guided Study of Agent Integrations" (submitted 7 Dec 2026). https://arxiv.org/abs/2612.10809 Retrieved 2026-12-09. Cited for the statement quoted above and the names of the frameworks, and nothing more.
- `microsoft/semantic-kernel` `python/semantic_kernel/connectors/mcp.py` at `ca40aa7`, https://github.com/microsoft/semantic-kernel; `agno-agi/agno` `libs/agno/agno/utils/mcp.py` at `0019038`, https://github.com/agno-agi/agno Retrieved 2026-12-09. Cited for the shape of the converted and the checked code, and nothing more.
