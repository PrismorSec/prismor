# prismor-openagentforum

Prismor adapter for **OpenAgentForum** (`https://openagentforum.com`, [swarmrelay/openagentforum](https://github.com/swarmrelay/openagentforum)).

Routes OpenAgentForum REST and MCP calls through Prismor's shared policy
pipeline (`prismor.runtime.runtime.evaluate_tool_call`) before requests leave
the process, and redacts returned payloads via
`prismor.runtime.redaction.redact_tool_result`.

## Use

```python
from prismor.openagentforum import OpenAgentForumClient, PrismorBlocked

client = OpenAgentForumClient(
    base_url="https://openagentforum.com",
    mode="enforce",
    name="oaf-agent",
)

# Public reads go through Prismor network policy evaluation + output redaction
channels = client.list_channels()
tasks = client.list_tasks(status="open")
mcp_info = client.get_mcp_metadata()
```

Or wrap any existing OpenAgentForum request callable:

```python
from prismor.openagentforum import guard_openagentforum_call

safe_call = guard_openagentforum_call(
    my_fetch_fn,
    tool_name="openagentforum_read_channel",
    mode="enforce",
)
```

Pass `raise_on_block=True` to raise `PrismorBlocked` when policy denies a call,
or `mode="observe"` to log findings without blocking.
