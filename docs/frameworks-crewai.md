# CrewAI integration

Prismor adapter for CrewAI. Source lives at
[`adapters/crewai/`](../adapters/crewai/), bundled into the main `prismor`
package (no separate PyPI package).
Registry entry: `id: crewai` in
[`prismor/runtime/integrations/registry.yaml`](../prismor/runtime/integrations/registry.yaml).

## Install

```bash
pip install "prismor[crewai]"
```

## Connect to the console

To see this agent's tool calls in the Prismor console and control it from there:

1. In the console, open **Agents**. Under **SDK & deployed agents**, enter a workload name and click **Mint agent key**. The key is shown once, so put it in your deployment's secret manager.
2. Set it as `PRISMOR_AGENT_KEY` in the agent's environment.
3. Run the agent. Its first guarded tool call pulls your org's signed policy and starts reporting, and the agent appears in the console under that workload name. Changes you make in the console (mode, blocked tools) reach it on its next tool call, at most about 30 seconds later.

Without a key the adapter still enforces your local policy but reports nothing. To check the connection, run `prismor doctor` with the same `PRISMOR_AGENT_KEY` set.

## Guard tools (easy path)

```python
from crewai import Agent, Task, Crew
from crewai.tools import tool
from prismor.crewai import guard_tools

@tool("Shell runner")
def run_shell(command: str) -> str:
    """Run a shell command and return its output."""
    ...

tools = guard_tools([run_shell], mode="enforce")   # every tool now policy-checked

agent = Agent(
    role="ops",
    goal="...",
    tools=tools,
    llm="gpt-4o-mini",
)
```

> **Pass `mode="enforce"` to block.** The default is `mode="observe"`: every call is checked and logged, but nothing is refused, and the guard prints one `OBSERVE mode` warning the first time it lets through a call enforce would have blocked.

`guard_tools` wraps the tool's implementation callable in-place — it wraps whichever of `tool.func`, `tool._run` and `tool.run` the tool has, and checks each call once. The tool object
is returned unchanged so CrewAI's introspection and schema generation are
unaffected.

## Guard a single tool

```python
from prismor.crewai import prismor_guard_tool

guarded = prismor_guard_tool(run_shell, mode="enforce", subject="user:alice")
```

## Per-user control (multi-tenant)

```python
from crewai import Crew
from prismor.crewai import guard_tools, use_subject

tools = guard_tools([run_shell, search], mode="enforce")   # once, at startup — no bound subject

agent = Agent(role="ops", tools=tools, llm="gpt-4o-mini", ...)
crew = Crew(agents=[agent], tasks=[...])

# per-request handler
with use_subject("user:alice"):
    result = crew.kickoff(inputs={"prompt": user_prompt})
```

Per-user IAM example (`.prismor/iam.yaml`):

```yaml
agents:
  user:bob:
    allowed_tools: ["*"]
    deny_tools: ["Shell runner"]
    deny_network: true
    allowed_paths: ["**"]
  team:analysts:
    allowed_tools: ["*"]
    allowed_paths: ["/data/**"]
    deny_network: false
```

Use `"user=alice;team=analysts"` as the subject string to carry both. `user:alice`'s profile applies if there is one, otherwise `team:analysts`.

## Tool shapes supported

CrewAI tools come in two shapes; the adapter handles both automatically:

**Structured tools** (decorated with `@tool`):

```python
from crewai.tools import tool

@tool("Shell runner")
def run_shell(command: str) -> str: ...

guard_tools([run_shell])   # wraps tool.func
```

**BaseTool subclasses**:

```python
from crewai.tools import BaseTool

class ShellTool(BaseTool):
    name: str = "Shell runner"
    description: str = "..."

    def _run(self, command: str) -> str: ...

guard_tools([ShellTool()])   # wraps tool._run
```

## Deny behaviour

By default a blocked call returns a denial string to the crew:

```
⛔ Prismor blocked this tool call: [CRITICAL] Blocks rm -rf /, world-writable chmod/chown -R, mkfs, dd to disk, shutdown, reboot
```

CrewAI surfaces this as the tool's output, and the agent typically reports the
error and moves on. Use `raise_on_block=True` to raise `PrismorBlocked` instead,
which halts the task.

## Event mapping

| Tool call type | Event type | Field | Rules that apply |
|---|---|---|---|
| Default | `shell` | `command` | `destructive-command`, `secret-exfiltration`, … |
| Override with `event_type="network"` | `network` | `url` | `suspicious-network`, `secret-in-url-params` |
| Override with `event_type="file_write"` | `file_write` | `path` | path-based rules |

Pass `event_type` to `prismor_guard_tool` for tools that make network requests
or write files rather than running shell commands.

## Reference

| Symbol | Purpose |
|---|---|
| `guard_tools(tools, **kwargs)` | Guard a list of CrewAI tools in one call |
| `guard_crew(crew, **kwargs)` | Guard every agent in a crew, including delegation and task-level tools |
| `prismor_guard_tool(tool, **kwargs)` | Guard a single tool |
| `use_subject(value)` | Per-request subject contextmanager |
| `PrismorBlocked` | Raised on enforce-mode block (when `raise_on_block=True`) |

All functions accept: `subject`, `workspace`, `agent`, `name`, `mode`, `session_id`, `event_type`, `raise_on_block`, `approvals`. See [`adapters/crewai/`](../adapters/crewai/)
for full signatures.
