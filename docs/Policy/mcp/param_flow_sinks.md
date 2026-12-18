---
policy_id: mcp_param_flow_sinks
category: mcp
topic: param_flow_sinks
rules:
  - id: MCP-215
    severity: high
    confidence: 0.5
    scope: tool
    fix_type: code
  - id: MCP-216
    severity: critical
    confidence: 0.55
    scope: tool
    fix_type: code
  - id: MCP-217
    severity: high
    confidence: 0.4
    scope: tool
    fix_type: code
  - id: MCP-218
    severity: high
    confidence: 0.35
    scope: tool
    fix_type: code
  - id: MCP-219
    severity: high
    confidence: 0.45
    scope: tool
    fix_type: code
  - id: MCP-220
    severity: critical
    confidence: 0.55
    scope: tool
    fix_type: code
  - id: MCP-224
    severity: high
    confidence: 0.4
    scope: tool
    fix_type: code
  - id: MCP-234
    severity: high
    confidence: 0.5
    scope: tool
    fix_type: code
references: [LLM02, LLM05, LLM06]
---

# Policy Rationale: MCP Tool Parameters That Reach a Dangerous Call

**Policy ID:** `mcp_param_flow_sinks`  
**File:** `mcp/param_flow_sinks.yaml`  
**Rules:** MCP-215, MCP-216, MCP-217, MCP-218, MCP-219, MCP-220, MCP-224, MCP-234  
**Severities:** high, critical, high, high, high, critical, high, high  
**Fix types:** code, code, code, code, code, code, code, code  
**References:** LLM02 (Sensitive Information Disclosure), LLM05 (Improper Output Handling), LLM06 (Excessive Agency)

> **Verification status.** The arXiv abstract for 2610.22301 was read through the arXiv API, the
> GitHub advisories GHSA-w7x8-q2gp-5cgg and GHSA-5324-3w58-qpp2 were read through the GitHub
> advisories API, all on 2026-11-27. GitHub advisory GHSA-v867-6qx2-gwmg (CVE-2026-118378), the
> source of MCP-218, was read through the same API on 2026-11-27. **Not read:** the full text of the arXiv paper, so the
> pack cites its abstract alone. **Not found, and therefore not assumed:** a true positive in
> public code. A scan of the Python MCP tools in `modelcontextprotocol/servers` (18 tools,
> commit `c799c85`) and of other cached repositories on 2026-11-27 produced no finding from
> these rules, because those tools pass their parameters to helper functions, which the check
> does not follow; the fixture is the sole place the rules are seen to fire. Precision and
> recall on real code are not measured. The advisories describe other products and library
> releases, not tools written with the MCP SDK.
>
> MCP-224 was added in static batch 9. The GitHub issue `agno-agi/agno#8699` was read through the
> GitHub API and the NVD record for CVE-2026-119050 through the NVD API, both on 2026-12-02.
> **Not read:** the Agno source at the release the NVD record names, so the description of
> `PandasTools` is the issue's account. **Not found, and therefore not assumed:** a true positive in
> public code. The Agno toolkit is not an MCP tool, so the rule does not apply to it. A scan of five
> cached MCP repositories (`modelcontextprotocol/servers` `c799c85`, `PrefectHQ/fastmcp` `ef1cc6f`,
> `sooperset/mcp-atlassian` `29518e3`, `oraios/serena` `23c06ff`, `getsentry/sentry-mcp` `713b680`)
> produced no MCP-224 finding; the `getattr` calls in them sit in helper functions that the check does
> not follow, so the fixture is the sole place the rule is seen to fire. Precision and recall on real
> code are not measured.
>
> MCP-234 was added in static batch 17. The NVD record for CVE-2026-120353 was read through the NVD API
> and apache/airflow pull request 76244 through the GitHub API, both on 2026-12-16. **Not found, and
> therefore not assumed:** a true positive in public code. No public MCP server that passes a tool
> parameter to a Jinja engine as the template was identified; the fixture is the sole place the rule
> is seen to fire, and precision and recall are not measured. The CVE concerns Airflow decorators, not
> MCP tools.

---

## What this policy covers

An MCP tool receives its arguments from a model. This policy has eight rules. Six read one
predicate, `tool_source_reaches_sink`, MCP-224 reads `tool_param_reaches_reflect_call` and MCP-234
reads `tool_param_reaches_template_source`. All three read
the flows that the one-function taint pass records on the tool (`taint_flows` in the scan output). The sole source is a parameter of the
tool function. A flow is a parameter value that reaches an argument of a sink call in the same
function, through assignments, f-strings or template literals, concatenation, `format`, `join`
and a fixed list of string and path wrappers.

- **MCP-215** (Python) and **MCP-219** (TypeScript): the sink is a subprocess call, a
  GitPython call, or a file or path call. MCP-215 reads `subprocess.*`, `os.system`,
  `os.popen`, `os.spawn*`, the `os` and `shutil` file calls, `open`, `Path(...)` methods and
  `repo.git.*`. MCP-219 reads the `child_process` calls and the `fs` calls.
- **MCP-216** (Python) and **MCP-220** (TypeScript): the sink is `eval`, `exec` or `compile`
  in Python, and `eval`, `new Function` or a `vm` run call in TypeScript.
- **MCP-217** (Python): the sink is the `user_id`, `agent_id`, `run_id`, `app_id` or
  `namespace` argument of a call on a mem0 memory client, and the value must be built by
  joining the parameter with other text.

- **MCP-218** (Python): the sink is the statement argument of `execute`, `executemany`,
  `executescript`, `exec_driver_sql` or `sqlalchemy.text`; a value passed in the bound
  parameters argument alone is not a flow, and a receiver whose name contains sandbox, interpreter,
  kernel, executor or runner is not read as a database.

- **MCP-224** (Python): the sink is a call whose target a parameter picks: `getattr(obj, param)(...)`,
  a name bound to `getattr(obj, param)` that is then called, `operator.methodcaller(param)`,
  `globals()[param]()`, `vars(obj)[param]()`, and `importlib.import_module(param)` or
  `__import__(param)`. It has its own predicate because `tool_source_reaches_sink` keeps its closed
  sink set: a build below schema 54 rejects a sink value it does not know, while a build below 54 skips
  a rule with an unknown predicate and reports META-005. A callable the parameter selected is not
  tainted for any other sink.

- **MCP-234** (Python): the sink is the template text of a Jinja-style engine: `jinja2.Template`
  (first positional or `source=`), `from_string` on any receiver except a bare CamelCase name (a
  capitalized name with a lowercase letter, such as `Recipe`) that is not imported from `jinja2`,
  which is taken to be a class (an all-caps constant such as `JINJA_ENV` and a dotted receiver such
  as `models.Recipe` are matched, so Jinja `Environment`, `SandboxedEnvironment` and
  `NativeEnvironment` and another object with a `from_string` method are still reported) and Flask
  `render_template_string`. Text joined into the template with an f-string, `+`, `.format` or `%`
  counts. Values passed to `.render()` are not sinks. It has its own predicate for the same reason
  as MCP-224 (schema 63).

Each rule fires once per tool, at the sink line of the first matching flow, and the
explanation names the parameter and its line. MCP-215 overlaps CSDK-004, which checks a
path-named parameter against `open`, `Path`, `shutil.*` and `os.*` for Claude SDK tools; MCP-215
adds the subprocess and git sinks and any parameter name, for MCP tools.

The sink, source and propagation tables are in `internal/analysis/taint_sinks.go` and
`taint_py.go`; the rule text lists what ends a flow.

---

## Why a parameter reaching these calls is flaggable

The arXiv paper "My Credentials, Please: Detecting Filesystem Capability Laundering in MCP
Servers at Scale" (arXiv:2610.22301) studies a vulnerability class in which "attacker-steered
arguments cause a tool to access sensitive host files outside its declared contract and
deployment scope". Its abstract reports that 787 of 4,806 triaged servers (16.4%) exhibit
filesystem capabilities despite non-filesystem functional classifications, and names two CVEs
in Anthropic's Git MCP Server. The pack cites it for the class of attacker-steered arguments
reaching host file access, and nothing more. It does not cite the paper for the subprocess
sinks or for any rate.

GitHub advisory GHSA-w7x8-q2gp-5cgg (CVE-2026-73487) describes Flowise nodes that run
LLM-generated Python after a regex blocklist, where prompt injection through an
unauthenticated API reached code execution. The pack cites it for the class of model-generated
code reaching an execution call, and nothing more.

The NVD record for CVE-2026-120353 describes Apache Airflow TaskFlow decorators that "rendered Jinja
templates a second time after the task runner had already rendered them", so a value copied into a
field "was evaluated as a template on the worker", and states that an attacker who controls such text
"could run arbitrary commands on the worker and read connection passwords and Variables". Airflow
renders task templates in a `SandboxedEnvironment` subclass, so the sandbox did not prevent this. The
pack cites it for MCP-234, for the class of outside text evaluated as a template, and nothing more.

GitHub advisory GHSA-5324-3w58-qpp2 (CVE-2026-116575) describes a mem0 session scope key built
by joining `user_id`, `agent_id` and `run_id` with unescaped `&` and `=`, so that a caller who
set just `run_id` produced another tenant's scope string. The pack cites it for the join
mechanism and nothing more. The pack states no further reasoning for treating a joined scope
key as a signal.

---

## Rule-by-rule defense

### MCP-215 — MCP tool parameter reaches a subprocess, git or file call without normalization (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** a Python `mcp_tool` with a flow from a parameter to a `shell`, `path_io` or
`file_write` sink. A `.resolve()` or `realpath` call on the value, `shlex.quote`, a cast to
`int`, `float` or `bool`, a `Literal` or `Enum` annotation, and an `if` test on the parameter
that raises or returns end the flow.

**Why it is flaggable:** the model chooses the value, so a path or an argument it supplies
reaches the call.

**Real-world consequence:** a path outside the intended directory is read or written, or an
unintended command argument is run, with the permissions of the server process.

**Severity:** the pack sets high and states no reasoning for it.

**Fix type — code:** resolve the path and check it against one root, pass a fixed executable
with an argument list, and check each value against an allowlist.

**Confidence 0.5:** The pack sets 0.5. The pack's explanation states these limits: just the
tool's own function is read; a helper that makes the call is not followed; attributes, module
variables, closures and dict or list elements are not followed; a resolved path is not
compared with a root by the check; a custom validator counts as an `if` test that raises
or returns; a wrapper outside the function is not seen; and a tool that exists to run commands
or read files is flagged.

### MCP-216 — MCP tool parameter reaches eval, exec or compile (Severity: critical, Confidence: 0.55, Fix type: code)

**What we detect:** a Python `mcp_tool` with a flow from a parameter to `eval`, `exec` or
`compile`.

**Why it is flaggable:** text the model wrote, or text placed in content it read, runs as
Python in the server process.

**Real-world consequence:** arbitrary code execution with the permissions of the server.

**Severity:** the pack sets critical and states no reasoning for it.

**Fix type — code:** parse data with `ast.literal_eval` or `json.loads`, map a fixed set of
operation names to functions, or run the code in a sandbox.

**Confidence 0.55:** The pack sets 0.55. The pack's explanation states these limits: just the
tool's own function is read; a helper that calls `eval` is not followed; a cast, an annotation
and an `if` test end the flow, and a blocklist test counts as a guard; `ast.literal_eval` and
`json.loads` are not sinks; and attribute and container flows are not followed.

### MCP-217 — MCP tool builds a memory scope key from parameters by concatenation (Severity: high, Confidence: 0.4, Fix type: code)

**What we detect:** a Python `mcp_tool` that joins a parameter with other text and passes the
result as a scope argument to a mem0 client call. A parameter passed alone is not flagged.

**Why it is flaggable:** a joined key is ambiguous when a value can carry the delimiter.

**Real-world consequence:** one caller's memory scope can equal another's.

**Severity:** the pack sets high and states no reasoning for it.

**Fix type — code:** keep identifiers in separate arguments, or validate each against a format
and reject the delimiter.

**Confidence 0.4:** The pack sets 0.4. The pack's explanation states these limits: a client is
recognized by a same-file binding to a mem0 constructor or by a name containing `mem0` or
`memory`; a bare parameter is not flagged; a key built in a helper is not seen; and the check
does not know the delimiter rules of the library version, so a fixed version is flagged too.

### MCP-218 — MCP tool parameter is built into SQL text passed to execute (Severity: high, Confidence: 0.35, Fix type: code)

**What we detect:** a Python `mcp_tool` with a flow from a parameter to the statement argument
of `execute` and the related calls. A bound value, a cast, a `Literal` or `Enum` annotation and
an `if` test on the parameter that raises or returns end the flow.

**Why it is flaggable:** GitHub advisory GHSA-v867-6qx2-gwmg describes a crafted `table_name`
given to a `describe_table` MCP tool that closed a quoted PRAGMA argument and ran stacked
statements, bypassing the mode that blocks writes and the write approval.

**Real-world consequence:** SQL the model or an attacker chose runs with the permissions of the
database connection the tool holds.

**Severity:** the pack sets high and states no reasoning for it.

**Fix type — code:** bind values, keep the statement text fixed, and check an identifier
against an allowlist before it is placed in the statement.

**Confidence 0.35:** The pack sets 0.35. The pack's explanation states these limits: just the
tool's own function is read; a helper that builds or runs the statement is not followed; bound
values are not flows; the method name is matched on any receiver except the code-runner names
above, so `execute` on a non-database object is flagged; and the check does not judge whether
an `if` test is a sound allowlist. A public scan of 21 repositories found one hit, a
`sandbox.execute(code)` call in `ggozad/haiku.rag` (commit `18f0b4f`), which is not SQL; the
receiver exclusion above was added for it and the repository then gave no hit. No true
positive was seen outside the fixture.

### MCP-224 — MCP tool parameter selects the attribute, method or module that is called (Severity: high, Confidence: 0.4, Fix type: code)

**What we detect:** a Python `mcp_tool` whose parameter picks the callable of a call, or the module an
import loads, inside the tool's own function. A name built by joining the parameter with other text, a
`getattr` whose result is read and not called, a dict literal or module-level table indexed by the
parameter, a call on an attribute of the selected object, a `Literal` or `Enum` annotation, a cast, and an
`if` test on the parameter that raises or returns end or avoid the flow.

**Why it is flaggable:** GitHub issue `agno-agi/agno#8699` reports that `PandasTools` takes the pandas
function name and its keyword arguments from the tool call, in `getattr(pd, create_using_function)(**function_parameters)`,
so a prompt-injected model can choose `read_pickle`; the NVD record for CVE-2026-119050 describes the
same toolkit as an unsafe reflection through `getattr()` with model-controlled function names. The pack
cites them for the class of a tool argument that selects the function that is called, and nothing more.

**Real-world consequence:** the model can name any callable the object or module holds. For a module
such as `pandas` that includes a reader that deserializes a pickle from a path or URL it also names, and
for `import_module` it includes any importable module.

**Severity:** the pack sets high and states no reasoning for it.

**Fix type — code:** map a fixed set of operation names to functions and reject any other name, declare
the parameter as a `Literal` or `Enum` of the allowed names, and do not pass model-chosen keyword
arguments to a function that reads a path or URL.

**Confidence 0.4:** The pack sets 0.4. The pack's explanation states these limits: just the tool's own
function is read and Python source alone is read; a parameter passed to a helper that calls `getattr` is
not found; a name built with a prefix, a `getattr` whose result is not called, a table indexed by the parameter and a call
on an attribute of the selected object are not flagged; a `Literal` or `Enum` annotation, a cast and an
`if` test end the flow, and the check does not judge whether the test is a sound allowlist; a tool that
dispatches to a documented set of methods is flagged and may be a false positive; TypeScript handlers are
not read. No true positive was seen outside the fixture.

### MCP-234 — MCP tool parameter is used as a template (Severity: high, Confidence: 0.5, Fix type: code)

**What we detect:** a Python `mcp_tool` whose parameter reaches the template text of `jinja2.Template`,
`from_string` or `render_template_string` inside the tool's own function, alone or joined with other
text. A `Literal` or `Enum` annotation, a cast, and an `if` test on the parameter that raises or returns
end the flow.

**Why it is flaggable:** Jinja templates run code. The model chooses the parameter, so text it wrote, or
text an attacker placed in a page, file or ticket the model read, is parsed and run as a template in the
server. Passing the same text as a `.render()` value is safe, so the call shape alone separates the two.

**Real-world consequence:** a "render note" tool takes a `template` argument; an injected instruction
makes the model send `{{ ... }}` that walks from the render context to configuration and secrets the
server holds, or through objects in the context to code execution in the server process.

**Severity — why high:** the impact class is code running in the server with the render context, as
in CVE-2026-120353. It is high, below MCP-216's critical, because the engine does not resolve the
environment behind the call. `jinja2.Template` and Flask `render_template_string` are never sandboxed,
and injection there can run code, but the check does not determine whether a given call is sandboxed or
whether the template reaches code.

**Fix type — code:** render a constant template and pass the parameter as a value; if callers must pick
a template, map a fixed set of names to reviewed files loaded with `get_template`.

**Confidence 0.5:** the call shape is specific to template parsing, and the flow reads one function.
The pack's explanation states these limits: just the tool's own function is read, so a parameter
passed to a helper that builds the template is not found; a cast, a `Literal` or `Enum` annotation
and an `if` test end the flow, and the check does not judge whether the test is a sound allowlist;
`from_string` is matched on any receiver except a bare CamelCase name (a capitalized name with a
lowercase letter, such as `Recipe`) that is not imported from jinja2, which is taken to be a class;
an all-caps constant such as `JINJA_ENV` and a dotted receiver such as `models.Recipe` are matched,
so another object with a `from_string` method is still reported; a sandboxed environment is still
reported; `get_template`, `render_template` and `string.Template` are not read. A tool whose purpose
is to render user-authored templates in a sandbox with an empty context is reported and may be a
false positive. No true positive was seen outside the fixture.

### MCP-219 — TypeScript MCP tool parameter reaches a child process or file call without normalization (Severity: high, Confidence: 0.45, Fix type: code)

**What we detect:** a TypeScript or JavaScript `mcp_tool` with a flow from a declared
parameter, read from the destructured first handler argument or as `args.name`, to a
`child_process` call or an `fs` call. `path.resolve`, a `Number()` cast, a `z.number`,
`z.boolean` or `z.enum` parameter, a schema `.parse` call and an `if` test that throws or
returns end the flow.

**Why it is flaggable:** as for MCP-215.

**Real-world consequence:** as for MCP-215.

**Severity:** the pack sets high and states no reasoning for it.

**Fix type — code:** resolve the path and check the prefix with a separator, use `execFile`
with an argument array, and check each value against an allowlist.

**Confidence 0.45:** The pack sets 0.45. The pack's explanation states these limits: just the
handler body is read; another function that makes the call is not followed; properties other
than declared parameters, class fields and module variables are not followed; a resolved path
is not compared with a root by the check; and bare `open` and `access` are not read unless
called on `fs`.

### MCP-220 — TypeScript MCP tool parameter reaches eval or new Function (Severity: critical, Confidence: 0.55, Fix type: code)

**What we detect:** a TypeScript or JavaScript `mcp_tool` with a flow from a declared
parameter to `eval`, `new Function` or a `vm` run call.

**Why it is flaggable:** as for MCP-216.

**Real-world consequence:** as for MCP-216.

**Severity:** the pack sets critical and states no reasoning for it.

**Fix type — code:** parse data with `JSON.parse`, map operation names to functions, or sandbox.

**Confidence 0.55:** The pack sets 0.55. The pack's explanation states these limits: just the
handler body is read; another function that calls `eval` is not followed; a cast, a numeric,
boolean or enum parameter, a schema `.parse` call and an `if` test end the flow; and
`JSON.parse` is not a sink.

---

## What this policy does not cover

- A parameter passed to a helper function, in the same file or another, and a sink inside a
  helper. Handler arguments passed whole to another function are not followed.
- Class state (`self.x`), module globals and closures over outer variables.
- Container elements beyond a literal: after `d = {"a": p}`, a read `d["a"]` is not tracked,
  and `lst.append(p)` does not taint `lst`.
- Sanitizers beyond the fixed list. A custom `validate(p)` counts as an `if` test that
  raises or returns.
- Template engines other than Jinja and Flask's `render_template_string` (Mako, Django templates, and
  TypeScript engines such as nunjucks, handlebars, ejs and lodash `template`), and a template loaded by
  name with `get_template` or `render_template`.
- Dynamic code other than the forms MCP-224 reads (`getattr` that is not called, names built at run
  time, TypeScript `obj[param]()` and `import(param)`), decorators that rewrite arguments, and
  framework middleware that validates arguments.
- Tools that discovery does not find, such as handlers registered through shapes the SDK
  discovery does not read.
- Other SDKs. The taint pass computes flows for each Python and TypeScript tool kind; the
  rules in this policy apply to MCP tools. Clone rules for the OpenAI, Claude, CrewAI, ADK and
  Pydantic AI packs, a TypeScript MCP-217 and a TypeScript SQL rule are not built.

---

## Recommendations beyond the fix

1. Keep tool functions short and call the dangerous operation inside a function that checks its
   own input; the check reads one function, and a short function is easier to review as well.
2. Make the server the source of tenant, user and root values, and give the tool no parameter
   for them.
3. Run MCP servers with the narrowest file and network permissions the host allows, so a missed
   check has a smaller reach.

---

## Sources

- Zeqian Huang, Mingyue Tang, Aonan Guan, Qiming Sun and Pengzhou He, "My Credentials, Please:
  Detecting Filesystem Capability Laundering in MCP Servers at Scale", arXiv:2610.22301 (abstract
  read through the arXiv API). Retrieved 2026-11-27. Cited for the class of attacker-steered
  arguments causing a tool to access host files outside its declared contract, and nothing more.
- GitHub advisory GHSA-w7x8-q2gp-5cgg, "Flowise Prompt Injection to RCE and SSRF via
  CSV/Airtable Agent Python Validator Bypass" (CVE-2026-73487). Retrieved 2026-11-27. Cited for
  the class of model-generated code reaching an execution call, and nothing more.
- GitHub advisory GHSA-5324-3w58-qpp2, "Mem0: Cross-tenant conversation leak via unescaped
  delimiter collision in session-scope key" (CVE-2026-116575). Retrieved 2026-11-27. Cited for
  the join mechanism of a scope key, and nothing more.
- GitHub advisory GHSA-v867-6qx2-gwmg, "Tabularis before 0.28.0 contains an SQL injection
  vulnerability in its SQLite driver" (CVE-2026-118378). Retrieved 2026-11-27. Cited for the class
  of a tool parameter placed into SQL text, and nothing more; the code it describes is not Python.
- GitHub issue `agno-agi/agno#8699`, "[Security] PandasTools: RCE via model-controlled pandas function
  selection (read_pickle)" (opened 2026-07-02). Retrieved 2026-12-02. Cited for MCP-224, for the class of
  a tool argument that selects the function that is called, and nothing more.
- NVD record CVE-2026-119050 (Agno PandasTools unsafe reflection), published 2026-10-29. Retrieved
  2026-12-02. Cited for the identifier and its one-sentence description, and nothing more.
- NVD record CVE-2026-120353 (Apache Airflow TaskFlow decorators render templates a second time).
  Retrieved 2026-12-16. Cited for MCP-234, for the class of outside text evaluated as a template, and
  nothing more.
- apache/airflow pull request 76244, "Render only the returned value in TaskFlow decorators that
  template it", merged 2026-11-02. Retrieved 2026-12-16. Cited for the fix of the CVE above.
