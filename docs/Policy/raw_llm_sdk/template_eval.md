---
policy_id: raw_llm_sdk_template_eval
category: raw_llm_sdk
topic: template_eval
rules:
  - id: RAW-004
    severity: high
    confidence: 0.4
    scope: repo
    fix_type: code
  - id: RAW-005
    severity: high
    confidence: 0.6
    scope: repo
    fix_type: code
references: [LLM05, LLM01]
---

# Policy Rationale: Outside Text Evaluated as a Jinja Template

**Policy ID:** `raw_llm_sdk_template_eval`  
**File:** `raw_llm_sdk/template_eval.yaml`  
**Rules:** RAW-004, RAW-005  
**Severities:** high, high  
**Fix types:** code, code  
**References:** LLM05 (Improper Output Handling), LLM01 (Prompt Injection)

> **Verification status.** The NVD record for CVE-2026-120353 was read through the NVD API, apache/airflow
> pull request 76244 through the GitHub API, and the oss-security post of 2026-11-26
> (`openwall.com/lists/oss-security/2026/11/27/1`) on the web, all on 2026-12-16. Airflow's task-template
> environment (`task-sdk/src/airflow/sdk/definitions/_internal/templater.py` at
> `bbe441e75dca028d632cedf12f80ce5a2fd7efff`) was read the same day: it renders with a subclass of
> `jinja2.sandbox.SandboxedEnvironment` unless the Dag asks for native objects.
> Real code for RAW-005: a sparse checkout of the apache/airflow providers named in the CVE
> (`providers/common/ai/src` and the decorators folders of `common/sql`, `cncf/kubernetes` and
> `standard`), scanned at providers/. At `d7b830037e478ee2fdfd9db9fc2b38b75f19e262`, the parent of the
> pull request's squash merge, RAW-005 gives **11 findings**, one per `render_template_fields` call in
> `execute()`: the six common.ai decorators (`agent.py`, `llm.py`, `llm_branch.py`,
> `llm_file_analysis.py`, `llm_schema_compare.py`, `llm_sql.py`), `common/sql` `sql.py` and
> `analytics.py`, `standard` `bash.py`, and two in `cncf/kubernetes` `kubernetes_cmd.py`. That matches
> the pull request's "11 call sites, 4 providers". At `bbe441e75dca028d632cedf12f80ce5a2fd7efff`, the
> merge, it gives **0 findings**; the `_do_render_template_fields` override in
> `common/ai/operators/agent.py` and the comment that names `render_template_fields` there are not
> matched. **Not found, and therefore not assumed:** a true positive for RAW-004 in public code. The
> same Airflow checkouts give no RAW-004 finding, and no public repository that passes model text to a
> Jinja engine as the template was identified, so the fixture is the sole place RAW-004 is seen to fire.
> Precision and recall of RAW-004 are not measured.

---

## What this policy covers

This policy has two repo-scope rules over Python code. The `raw_llm_sdk` category loads for any
scan, so each rule's own predicate gates it. Files under test paths are not judged.

- **RAW-004** reads `RepoInventory.RepoFlows` through `repo_llm_output_reaches_template_source`. The
  one-function taint pass runs over every function of a file that holds both a chat-model call
  marker and a template marker (`jinja2`, `render_template_string` or `from_string(`; the module
  name stands in for the call, so an import alias such as `from jinja2 import Template as T` still
  passes). The source is the result of a chat-model SDK call from the same fixed list as RAW-003
  (the OpenAI chat, completions and responses calls, the Anthropic messages call, Gemini
  `generate_content`, LiteLLM, Ollama, `invoke` on a model object). The sink class `template_source`
  is the template text of `jinja2.Template` (first positional or `source=`, including `Template`
  imported from `jinja2`), `<recv>.from_string` (first positional or `source=`; matched on any
  receiver except a bare CamelCase name (a capitalized name with a lowercase letter, such as
  `Recipe`) that is not imported from `jinja2`, which is taken to be a class; an all-caps constant
  such as `JINJA_ENV` and a dotted receiver such as `models.Recipe` are matched, so an
  `Environment`, `SandboxedEnvironment` or `NativeEnvironment` receiver and another object with a
  `from_string` method are still reported) and Flask `render_template_string`. Text joined into the
  template with an f-string, `+`, `.format` or `%` counts. Values passed to `.render(...)` are not
  sinks. The rule reports one finding per flow, on the template call.
- **RAW-005** reads the code fact kind `template_fields_rendered_in_execute` through
  `repo_template_fields_rendered_in_execute`. In a Python file that imports `airflow` (`import
  airflow`, `import airflow.x`, `from airflow... import ...`), discovery records each call of
  `render_template_fields` (as `self.render_template_fields(...)`, `super().render_template_fields(...)`
  or the bare name) made directly in the body of a method named `execute` defined in a class. Nested
  `def`, `lambda` and class bodies inside `execute` are not read, and the attribute name must match
  exactly, so `_do_render_template_fields` does not count. The rule reports one finding per call.

RAW-004 runs in its own taint mode with its own prefilter. RAW-003's mode and prefilter are unchanged,
so a template call in a file never adds a RAW-003 flow.

---

## Why outside text as a template is a distinct concern

Jinja is a small programming language. A template can read attributes, call methods and walk from any
object it can reach to others, and the render context decides what it can reach. Passing text as a
*value* (`Template("Hi {{ name }}").render(name=text)`) is safe: the engine inserts it and does not
parse it. Passing text as the *template* makes the engine parse and run it. Code that does this with
text the model wrote, or with text that has already been through one render, hands the author of that
text the template language.

CVE-2026-120353 is the second shape. The NVD record states that the Airflow TaskFlow decorators
`@task.bash`, `@task.sql`, `@task.analytics`, `@task.kubernetes_cmd` and the common.ai decorators
"rendered Jinja templates a second time after the task runner had already rendered them, so any value
copied into env, op_args, op_kwargs or the returned prompt, command or SQL was evaluated as a template
on the worker", and that an attacker who can trigger a Dag run, or who controls text a Dag passes in
(it names a ticket or a downloaded document), "could run arbitrary commands on the worker and read
connection passwords and Variables". apache/airflow pull request 76244 describes the cause as a
`self.render_template_fields(context)` call inside `execute()` and fixed it by rendering only the
returned value with `self.render_template(...)`.

The same record is why a sandbox does not clear a finding. Airflow renders task templates with a
`SandboxedEnvironment` subclass, and the CVE still reached connection passwords and Variables: the
sandbox restricts attribute access, not what the render context hands the template.

---

## Rule-by-rule defense

### RAW-004 — Model output is used as a template (Severity: high, Confidence: 0.4, Fix type: code)

**What we detect:** a Python function, outside test paths, in which the result of a chat-model SDK call
reaches the template text of `jinja2.Template`, `from_string` or `render_template_string`, alone or
joined with other text, through assignments, attribute and index reads and string wrappers. Gated by
`repo_llm_output_reaches_template_source: true`.

**Why it is flaggable:** the model's reply is steered by its input, which includes documents, web
pages and tool results the model read. Parsed as a template, that reply runs as template code.

**Real-world consequence:** a summariser asks the model to "write the summary as a Jinja template" so
it can fill in names; a ticket the model summarised carries `{{ ... }}` that walks from the render
context to configuration, secrets or, through objects in the context, to code execution in the
process.

**Severity — why high, above RAW-003's medium:** rendering model text as a Jinja template has few
legitimate uses, while RAW-003's shell and code-execution sinks are often deliberate sandboxed code
runners. The impact class is the same as the CVE's: code that runs with whatever the render context
exposes. It is high, not critical, because the engine does not resolve the environment behind the
call. `jinja2.Template` and Flask `render_template_string` are never sandboxed, and injection there
can run code, but the check does not determine whether a given call is sandboxed or whether the
template reaches code.

**Fix type — code:** the template must become a constant and the reply a value passed to `.render()`;
no configuration closes this.

**Confidence 0.4:** the pack's explanation states these limits: a single function is read; a value
passed to a helper that builds the template, and a model call made in a helper, are not found; model
calls are matched by name from a fixed list, so a wrapper with another name is not a source; an `if`
test that raises or returns ends the flow without a check that it is an allowlist; `from_string` is
matched on any receiver except a bare CamelCase name (a capitalized name with a lowercase letter,
such as `Recipe`) that is not imported from jinja2, which is taken to be a class; an all-caps
constant such as `JINJA_ENV` and a dotted receiver such as `models.Recipe` are matched, so another
object with a `from_string` method is still reported. False positives: a template call whose
environment has an empty or constant context still reports, and so does an application that intends
the model to write templates and sandboxes them. No true positive was seen outside the fixture.

### RAW-005 — An Airflow operator renders its template fields again in execute (Severity: high, Confidence: 0.6, Fix type: code)

**What we detect:** a `render_template_fields` call made directly in the `execute` method of a class,
in a Python file that imports `airflow`, outside test paths. Gated by
`repo_template_fields_rendered_in_execute: true`.

**Why it is flaggable:** Airflow renders an operator's template fields before it calls `execute()`. A
second `render_template_fields` call renders the rendered values again, so text the first pass
inserted (a dag-run conf value, an upstream XCom, a ticket) is parsed as a template.

**Real-world consequence:** the CVE's own case: a user who can only trigger a Dag run puts `{{ ... }}`
in the run conf; a decorator copies it into `env` or `op_kwargs`, the task runner renders it once into
a string, and the second render runs it on the worker with the task context, including connections and
Variables.

**Severity — why high:** the NVD record describes command execution on the worker and reading
connection passwords. It is not critical because the attacker needs a way to put text into a field the
operator renders (trigger permission, or control of text the Dag passes in), and an operator that
renders only constant fields twice is not exploitable.

**Fix type — code:** remove the call; if a value produced inside `execute()` needs templating, render
that value alone with `self.render_template(value, context)`, the shape of the merged fix.

**Confidence 0.6:** the real-code gate finds all 11 call sites the pull request removed and none after
it. The pack's explanation states these limits: only a direct call in `execute` is read, so a call
through a helper is missed; a guard that skips already-rendered fields is not recognised; a custom
operator that sets new field values before rendering them (so the second render is the first for those
values) is reported and may be a false positive.

---

## What this policy does not cover

- Other template engines: Mako, Django templates, and TypeScript engines (nunjucks, handlebars, ejs,
  lodash `template`).
- Cross-function flows: model output passed to a helper that builds the template, and a model call made
  in a helper.
- `env.get_template(name)`, Flask `render_template(name)` and `string.Template`: the first two load an
  author's file by name, and `string.Template` runs no code.
- Airflow template fields set from `dag_run.conf` and rendered once: that is data, rendered once, and is
  not a second pass.
- RAW-005 through a helper: a `self.<helper>()` called from `execute` that calls
  `render_template_fields` is not followed, and neither is a re-render through another method name
  (`render_template` on a whole field set, `_do_render_template_fields`).
- The tool-scope twins of RAW-004 for MCP and LangChain tools are MCP-234 and LC-207, in those
  categories' `param_flow_sinks` pages; other SDK categories have none yet.

---

## Recommendations beyond the fix

```python
import jinja2
from openai import OpenAI

client = OpenAI()
SUMMARY = jinja2.Template("Summary for {{ customer }}:\n{{ text }}")


def summarize(ticket: str, customer: str) -> str:
    r = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": ticket}])
    reply = r.choices[0].message.content or ""
    # The reply is a value, never the template.
    return SUMMARY.render(customer=customer, text=reply)
```

```python
from airflow.models import BaseOperator


class TicketOperator(BaseOperator):
    template_fields = ("prompt",)

    def execute(self, context):
        # The runner has already rendered self.prompt; do not render the fields again.
        command = self.build_command()
        # Render a value produced here, alone, if it must be templated.
        command = self.render_template(command, context)
        return command
```

1. Keep secrets, connections and clients out of the render context; pass the template only the plain
   values it prints.
2. If users must author templates, load reviewed files with `get_template` from a fixed directory and
   still render them in a `SandboxedEnvironment`.
3. Upgrade the Airflow providers to the releases the advisory names (standard 1.22.0, cncf-kubernetes
   11.0.0, common-sql 3.0.0, common-ai 1.2.0 or later).

---

## Sources

- NVD record CVE-2026-120353: https://nvd.nist.gov/vuln/detail/CVE-2026-120353 (read 2026-12-16
  through the NVD API). Cited for the Airflow decorators' second render and its impact, and as the
  class of outside text evaluated as a template.
- apache/airflow pull request 76244, "Render only the returned value in TaskFlow decorators that template
  it", merged 2026-11-02 as `bbe441e75dca028d632cedf12f80ce5a2fd7efff`:
  https://github.com/apache/airflow/pull/76244 (read 2026-12-16). Cited for the cause (a
  `render_template_fields` call in `execute()`), the fix, and the 11 call sites.
- oss-security, "CVE-2026-120353: Apache Airflow ... Code execution on the worker via Jinja in Dag run
  conf or task arguments passed to @task.bash and similar TaskFlow decorators", 2026-11-26:
  https://www.openwall.com/lists/oss-security/2026/11/27/1 (read 2026-12-16). Cited for the affected
  provider versions.
- apache/airflow `task-sdk/src/airflow/sdk/definitions/_internal/templater.py` at
  `bbe441e75dca028d632cedf12f80ce5a2fd7efff` (read 2026-12-16). Cited for Airflow rendering task
  templates in a `SandboxedEnvironment` subclass.
