# The LLM proxy

`prismor proxy` puts Prismor on the agent's model traffic. It is the only
enforcement surface that does not need the agent's cooperation: every other one
requires something to be hooked, wired, or imported, and this one requires only
that requests to the model pass through a URL you control.

To skip running it yourself, use the one Prismor hosts at
`https://proxy.prismor.dev`: see [Hosted proxy](./hosted-proxy.md).

```bash
prismor proxy --mode enforce

# then point an agent at it
ANTHROPIC_BASE_URL=http://127.0.0.1:7080 claude
codex -c openai_base_url=http://127.0.0.1:7080/v1
```

Codex does not read `OPENAI_BASE_URL`: started that way it talks to OpenAI
directly and the proxy sees nothing. Pass `-c openai_base_url=...` (or set
`openai_base_url` in `~/.codex/config.toml`). An API key and a ChatGPT login both
work: a request that names a ChatGPT account goes to `chatgpt.com`, the rest to
the OpenAI API. Codex first tries a WebSocket to `/v1/responses`. The proxy
answers `426 Upgrade Required` and Codex uses HTTPS instead; it may print one
"failed to connect to Responses WebSocket" error, which is expected.

```python
# Google Gen AI SDK -- Gemini API, Vertex, Gemini Enterprise Agent Platform
from google import genai
from google.genai import types

client = genai.Client(http_options=types.HttpOptions(base_url="http://127.0.0.1:7080"))
```

### Keep an agent connected: `prismor proxy connect`

```bash
prismor proxy connect claude     # or codex, grok, antigravity, all
prismor proxy connect all --dry-run   # the lines that would go in; nothing is written
prismor proxy connect claude --mode enforce   # the proxy blocks too (Claude Code and Codex)
prismor proxy status
prismor proxy status --probe     # does each agent's own setting reach the running proxy?
prismor proxy disconnect claude
```

The dashboard does the same in one click: **Get started**, step 2, **Connect all** or one
switch per agent (`prismor dashboard`). Switching one off there takes your Prismor password.

`connect` starts the proxy in the background and at every login, then points the agent
at it in the agent's own settings. Logins stay as they are, subscriptions included.
`disconnect` takes out only what Prismor wrote. Each file is copied as it was to
`~/.prismor/proxy-backups/` before its first change.

| Agent | What `connect` changes |
|---|---|
| Claude Code | `env.ANTHROPIC_BASE_URL` in `~/.claude/settings.json` |
| Codex | `openai_base_url` in `~/.codex/config.toml` |
| Grok Build | `endpoints.cli_chat_proxy_base_url` in `~/.grok/config.toml`. For the normal login; an `XAI_API_KEY` goes around it. Not yet run with a real login |
| Antigravity CLI | `export CLOUD_CODE_URL=...` in your shell profile (zsh or bash), so open a new terminal. For a personal Google login |

- The connected proxy masks secrets and logs. It does not block tool calls; the agent's
  hooks do (`prismor install-hooks --agent <agent> --scope global`).
- With Prismor's hooks on too, Claude Code and Codex sessions are checked and recorded once,
  by the hooks. The proxy still masks them, applies your organization's blocks to the whole
  request, and records what a hook cannot see, such as a tool the provider runs. Grok Build
  and Antigravity do not say which session a request belongs to, so those show up twice.
- An agent that already has its own model address, or uses a cloud provider, is left alone.
  For Claude Code that includes `ANTHROPIC_BASE_URL` in the shell you run `connect` from.
- The proxy that starts at login keeps your `HTTPS_PROXY`, `SSL_CERT_FILE` and similar
  settings from the last shell that had them. To clear one, disconnect every agent and
  connect again.
- If the proxy is stopped, a connected agent cannot reach its model.
- Claude Code turns off `/remote-control` and claude.ai connectors. Sessions in the Claude
  desktop app use the app's own address and go around the proxy.
- The start at login needs macOS, or Linux with systemd. Elsewhere, run `connect` again
  after a restart. `--no-service` skips it.
- An agent cannot run `disconnect` itself where Prismor's hooks block, nor edit the settings
  above. A person still can: `status --probe` says when a setting no longer names the proxy,
  and what in the current shell or folder sends sessions around it (an API key, a repo's own
  address, the Claude desktop app).
- The connected proxy masks and logs. With `--mode enforce` it also blocks for Claude Code and
  Codex: prompts, the tool calls the model asks for, and tool results, by the same policy as the
  hooks. Grok Build and Antigravity stay in observe, since enforce refuses request paths the
  proxy does not know. `--mode observe` puts an agent back; an agent cannot run that itself
  where hooks block. With hooks as well, a tool call is decided by both and recorded once.
- Nothing forces an agent through the proxy. `prismor proxy --lock-network -- <agent>` (macOS)
  does, for one run.
- With hooks, a session counts as recorded by them for 30 minutes after a hook last ran in it.
  Remove the hooks during a session and the proxy starts recording it again after that.
- Remove the connections (`prismor proxy disconnect all`) before you uninstall Prismor. A
  running proxy does this itself when the package goes; a stopped one cannot.
- Antigravity needs zsh or bash. For another shell, export `CLOUD_CODE_URL` yourself.
- Any other agent: `prismor proxy -- <agent>`, below. Cursor and Kiro use a protocol the
  proxy cannot read; use hooks for those.

### Without a base URL: `prismor proxy -- <agent>`

Claude Code turns off `/remote-control` and claude.ai connectors when
`ANTHROPIC_BASE_URL` is set to a custom value. To keep them, let Prismor start the agent:

```bash
prismor proxy --mode enforce -- claude
```

The agent runs as a child with `HTTPS_PROXY` set to a loopback port, and with a
local CA (`$PRISMOR_HOME/warp/ca.pem`) trusted only in that child's
environment. Nothing goes into the system keychain. Calls are judged against the
directory you start the agent in (its `.prismor/` policy, as its hooks are), unless
`--workspace` names another. Needs the `openssl` CLI.

A repo's `.claude/settings.json` (or `settings.local.json`) outranks the
environment warp gives Claude Code. If its `env` sets a base URL, a proxy or a
Bedrock/Vertex/Foundry switch, model traffic goes around the tunnel. Warp checks
for that before it starts: enforce refuses to launch, observe warns. Only
managed settings outrank a repo's settings (see
[system install](system-install.md)).

**Model hosts** are decrypted, and their model traffic goes through the proxy and
back to the host the agent called. That covers generation, token counting,
embeddings and batches. OAuth, telemetry and the WebSockets behind
`/remote-control` go straight to the real host. A WebSocket on a generation path
is refused so that the client falls back to HTTPS. Live audio sessions
(`/v1/realtime`, Gemini Live) have no HTTPS form to fall back to: enforce refuses
them, observe logs them and lets them through.

Hosts that serve only models (Groq, Mistral, DeepSeek, xAI, Together, Fireworks, Cerebras,
the Hugging Face router) also have model calls on paths of their own, such as Mistral's
`/v1/agents/completions`. Every `POST` there goes through the proxy, except a file upload
(`multipart/form-data`). Enforce refuses a path it cannot read.

The built-in list has Anthropic, OpenAI, ChatGPT, Gemini, OpenRouter, Groq, Mistral, DeepSeek,
xAI, Together, Fireworks, Cerebras, the Hugging Face router and the coding agents' own hosts.
The decrypted hosts are that list, plus the Bedrock, Vertex or Foundry
host that Claude Code's own variables name (`CLAUDE_CODE_USE_BEDROCK` with
`AWS_REGION`, and so on). Add any other model host to `$PRISMOR_HOME/proxy.json`:

```json
{"warp_hosts": ["my-resource.openai.azure.com"]}
```

**Every other host** is tunnelled without being decrypted. The address is logged
in the session and checked against `settings.egress`; a denied host gets a `403`.
A model host you deny is refused in the same way. Under `default: deny`, the eight providers
above and Grok Build's host need an entry in `allow`, unless you name them in `warp_hosts`. The agent's own model
hosts do not.

**Company proxy.** If `HTTPS_PROXY` is already set, connections out go through it,
with its credentials, and `NO_PROXY` still applies to them. The same is true of
`prismor proxy` without an agent. Only `http://` proxy URLs are supported; with
another scheme Prismor prints a warning and connects directly. A `NO_PROXY` entry
that covers a model host is dropped from the agent's environment.

**Locking the network (macOS).** `HTTPS_PROXY` is only a request: a program can
unset it. To have the OS enforce it, add `--lock-network`:

```bash
prismor proxy --mode enforce --lock-network -- claude
```

The agent and everything it starts can then connect only to this machine, so the
tunnel is the only way out. Plain `http://` URLs, `ssh`, and the agent's own
sandbox do not work under it. DNS lookups still work, and so does any service
already listening on loopback, which could itself relay traffic.

| Agent | Command | Model host | Checked 2026-11-21 |
|---|---|---|---|
| Claude Code | `prismor proxy -- claude` | api.anthropic.com | prompts + tool calls screened, subagents in one session, `/remote-control` kept |
| Codex (ChatGPT login) | `prismor proxy -- codex` | chatgpt.com | prompts screened (zstd body decoded, see below); WebSocket refused, HTTPS fallback works |
| OpenCode | `prismor proxy -- opencode` | opencode.ai (default model) | prompts screened |
| Antigravity CLI | `prismor proxy -- agy` | daily-cloudcode-pa.googleapis.com | prompts + tool calls screened (CloudCode envelope unwrapped; agy tools mapped as in the Antigravity hook: `run_command` → shell, `write_file`/`edit_file` (agy 1.5; `write_to_file`/`replace_file_content` in older builds) → file write, `read_file` → file read, `run_workflow` → shell (`python3 …`), `call_mcp_tool` → MCP) |
| cursor-agent | — | api2.cursor.sh | own protocol, not screened |

Checked 2026-12-31 against a scripted model, not the real providers, in enforce. In each, a
token in the prompt was masked, an allowed command ran, and a denied one did not run and the
agent was told: Claude Code 2.1.358, Codex 0.177.1, OpenCode 1.18.16, Goose 1.46.0, Qwen Code
0.24.4, OpenHands CLI 1.16.0, Grok Build 1.0.92.

If no model call came through by the time the command ends, Prismor says so. The command then
used a host outside the list, or a client that ignores `HTTPS_PROXY`.

One agent run is one proxy session when the agent sends its own session id
(`X-Claude-Code-Session-Id`, Codex `session-id`, `x-opencode-session`). Each
event carries `client_session_id`, the id the agent's hooks log under, and
`thread`, which separates the main agent, each subagent and side queries.

Codex on a ChatGPT login compresses its request bodies with zstd. Python 3.14+
reads them as is; on an older Python, install `zstandard` where Prismor runs
(`pip install zstandard`), or turn the compression off with
`prismor proxy -- codex -c features.enable_request_compression=false`. Without
either, enforce refuses the request and says so, and observe forwards it
unscreened.

Not covered yet: agents that pin certificates, and a launcher killed with
SIGKILL leaves the agent running.

Request bodies may be sent with `Content-Length` or chunked (what .NET's
`HttpClient` and streamed uploads do), up to 32 MB.

`GET /health` reports the surface and mode. Paths that are not generation, such
as `/v1/models`, token counting (including `/v1/responses/input_tokens`) and
embeddings (OpenAI `/embeddings`, Gemini `:embedContent` and
`:batchEmbedContents`), are forwarded with secrets masked but are not judged. In enforce, a path the proxy does not recognise is refused;
in observe it is forwarded, masked.

![The proxy denying a proposed tool call, buffered and streamed](llm-proxy/enforce.png)

The same run as an animation: [demo.gif](llm-proxy/demo.gif).

## Pointing an SDK or framework at it

The shortest way changes no code. Start your app with Prismor in front:

```bash
prismor proxy --mode enforce -- python app.py
prismor proxy --mode enforce -- node app.mjs     # Node 22.21 or newer
```

Older Node versions have no way to send `fetch` through a proxy, so there set a base URL. To
run the proxy as a service of its own, set a base URL too.

Every client below needs only its base URL changed. `$P` is the proxy,
`http://127.0.0.1:7080`. Copy the suffix exactly, since it differs between
libraries: with the wrong one the provider answers `404`, or enforce refuses with
`this path is not a screened generation route`.

### Python

| Library | Setting |
|---|---|
| OpenAI SDK | `OpenAI(base_url="$P/v1")` |
| Anthropic SDK | `Anthropic(base_url="$P")` |
| Google Gen AI | `genai.Client(http_options=types.HttpOptions(base_url="$P"))` |
| OpenAI Agents SDK | `OpenAIResponsesModel(model, AsyncOpenAI(base_url="$P/v1"))`, or `OpenAIChatCompletionsModel` the same way |
| LangChain / LangGraph | `ChatOpenAI(base_url="$P/v1")`, `ChatAnthropic(base_url="$P")`, `ChatGoogleGenerativeAI(base_url="$P")` |
| Pydantic AI | `OpenAIProvider(base_url="$P/v1")`, `AnthropicProvider(base_url="$P")`, `GoogleProvider(base_url="$P")` |
| LlamaIndex | `OpenAI(api_base="$P/v1")` |
| LiteLLM | `api_base="$P/v1"` for `openai/`, `"$P"` for `anthropic/` and `ollama_chat/`, `"$P/v1beta"` for `gemini/` |
| smolagents | `OpenAIServerModel(api_base="$P/v1")` |
| Agno | `OpenAIChat(base_url="$P/v1")`, `Claude(client_params={"base_url": "$P"})` |
| Ollama | `Client(host="$P")` |

### TypeScript

| Library | Setting |
|---|---|
| OpenAI SDK | `new OpenAI({ baseURL: "$P/v1" })` |
| Anthropic SDK | `new Anthropic({ baseURL: "$P" })` |
| Google Gen AI | `new GoogleGenAI({ apiKey, httpOptions: { baseUrl: "$P" } })` |
| Vercel AI SDK | `createOpenAI({ baseURL: "$P/v1" })`, `createAnthropic({ baseURL: "$P/v1" })`, `createGoogleGenerativeAI({ baseURL: "$P/v1beta" })` |
| Mastra | give the agent a model from one of the Vercel AI SDK providers above |
| OpenAI Agents SDK | `new OpenAIResponsesModel(new OpenAI({ baseURL: "$P/v1" }), model)`, or `OpenAIChatCompletionsModel` |
| LangChain.js / LangGraph.js | `new ChatOpenAI({ configuration: { baseURL: "$P/v1" } })`, `new ChatAnthropic({ anthropicApiUrl: "$P" })` |
| Ollama | `new Ollama({ host: "$P" })` |

### What your code sees when Prismor says no

- **A denied tool call** is not an error. The call is gone from the reply and the
  assistant text says `Blocked by Prismor [rule]: ...`, so an agent loop ends
  normally and the tool never runs. Allowed calls in the same turn still run.
- **A refused request** (a model that is not allowed, a spend cap) is HTTP `403`,
  which each SDK raises as its own permission error carrying the same message.
  Some frameworks report it as an event or a failed run result instead of
  raising (Agno emits `RunError` when streaming), so check for that.

### What was tested

Checked 2026-12-10 against a mock provider, not the real APIs: plain replies,
allowed, denied and mixed tool calls, secrets masked in both directions, and a
refused model, each streamed and not. Python: openai 3.66.0, anthropic 2.19.0,
google-genai 2.34.0, openai-agents 0.27.0, langchain 1.5.3, pydantic-ai 2.80.0,
llama-index-llms-openai 0.9.1, litellm 1.113.1, smolagents 1.26.0, agno 3.3.2,
ollama 0.6.5. TypeScript: openai 7.72.0, @anthropic-ai/sdk 1.19.0,
@google/genai 3.9.0, ai 7.1.4, @openai/agents 0.23.2, @langchain/langgraph
1.7.8, @mastra/core 1.89.0, ollama 0.6.4.

Checked 2026-12-31 under `prismor proxy --mode enforce --` with no change to the app's code, against
a scripted model: a masked token, an allowed call and a denied call. Python: openai 3.77.0,
anthropic 2.25.0, google-genai 3.12.0, openai-agents 0.30.0, langgraph 1.3.6, pydantic-ai 2.85.0,
llama-index-llms-openai 0.9.1, litellm 1.116.0, smolagents 1.26.2, agno 3.3.7, dspy 3.5.1,
strands-agents 1.72.0, haystack-ai 3.6.0, google-adk 2.17.1, crewai 1.15.56, autogen-agentchat
0.7.5. Node 24.8: openai 7.83.0, @anthropic-ai/sdk 1.25.0, @google/genai 3.12.0, ai 7.1.23,
@openai/agents 0.25.0, @langchain/langgraph 1.8.2, @mastra/core 1.91.0.

## What it screens

What goes to the model, and what comes back.

**The outbound prompt.** Every message and tool result is flattened into one
`prompt` event and evaluated. The operator's own system/developer prompt is not
judged as an attack (Claude Code's and Codex's talk about shells, secrets and
"ignore" on purpose, and were flagged every turn), but it is masked like
everything else. The whole body is then cloak-masked on the
way out, so a live credential the agent pulled into its context does not land in
a third party's logs. Masking runs in both modes, matching the mirror: `prismor
pause` suspends policy, not secret masking.

**The tool calls the model proposed.** This is the part that distinguishes the
proxy from a text filter. A `tool_use` block in the response is not treated as
prose — it is reshaped by `mirror.shape_call_event` into the same `shell` /
`file_read` / `file_write` / `network` event a Bash hook produces, then run
through the same `evaluate_tool_call`. A rule that stops a command at the hook
layer therefore also stops the model from *proposing* that command here, with
no second rule to write and no second place for the two to disagree. A tool the
proxy has never heard of falls back to the generic payload event rather than
being waved through.

Denied calls are replaced, not deleted: the turn keeps a text block explaining
the refusal. An agent handed a silent no-op simply tries again; one told why
stops. For Claude Code the call is instead renamed `Blocked_by_Prismor__<rule>` with
the reason as its input, so the agent reads the refusal and carries on with the turn.

**Commands that name a cloaked secret.** The model only ever sees the placeholder,
so that is what its command holds. A shell never fills one in, and an agent with no
Prismor hook has nothing else that would. When policy allows such a call, the proxy
hands it over as

```bash
prismor cloak run -- bash -c '<the command>' prismor-proxy
```

which fills in the values as the command starts, screens the filled-in command, and
masks its output. It works in both modes, for shell calls in every API above and for
the `cmd` strings in a Codex code-mode script. When the agent sends the conversation
back, the proxy restores the original command, so the model never sees the wrapper.

- It needs the proxy on the agent's machine (a loopback address), `prismor` on the
  agent's `PATH`, and the secret in that machine's vault (`prismor cloak add`).
  Anything else is passed on unchanged, so the hosted proxy never does this.
- Claude Code with Prismor's cloak hooks is left alone: its hook does the same job.
- The agent asks permission for, and shows, the wrapped command. A rule in its own
  settings such as `Bash(curl:*)`, allow or deny, does not match it. Prismor's
  policy has already judged the command inside.
- The output arrives when the command ends, also for one sent to the background.
- Not covered: Windows, Claude Code's `Monitor`, an argument list that is not a
  shell's `-c`, a command a code-mode script builds from pieces, and requests the
  client signed for AWS itself.

This holds for every call type the client is expected to run, including the
Responses API's `shell_call`, `apply_patch_call`, `computer_call` and
`mcp_approval_request`, and chat `custom` tools. An unknown `*_call` type is
judged too.

Codex's code mode sends one `exec` call holding JavaScript that calls the real
tools. The commands (`tools.exec_command`, `tools.write_stdin`) and patches
(`tools.apply_patch`) written in that script are judged as well, and one denied
call refuses the whole script. This reads string literals, so a command a script
assembles from pieces at run time is not seen.

**Content the agent did not write.** Tool results, text documents and tool
descriptions are judged one at a time. In enforce, a piece that policy blocks as
prompt injection is replaced with a note before the request leaves, and the rest
of the turn goes through. A finding that only warns is logged and changes
nothing. For a known coding agent, only `mcp__*` tool descriptions are judged:
its built-in tools are part of the agent. A file that quotes attack strings, such
as a security tool's own tests, can be withheld; ordinary code rarely is.

**Tools the provider runs.** Web search, code execution and remote MCP servers
run on the provider's side, so nothing can stop the call later. The request is
where policy applies: a hosted tool or a declared MCP server that policy denies
is removed from it. The calls that do run are logged as provider-side events.

**Images in the reply.** A chat client fetches a markdown or HTML image as soon as
it renders, which can carry data out in the URL. An image whose host
`settings.egress` denies is removed from the reply.

## One session per conversation

A chat UI sends its whole history every turn, so the opening exchange is the
one thing constant across a conversation and different between conversations.
The proxy hashes it and threads a chatbot's turns into one session — without
that, every conversation the process ever proxied lands in a single session
keyed on the proxy's pid, which is a log file rather than a session.

A caller that knows its own conversation id can say so with an
`X-Prismor-Session` header; it is sanitized, not trusted verbatim, and appended
to the surface's own id. A request with no conversation at all (a bare
completion, a health probe) falls back to the process session.

The prompt is stored both ways. Policy reads the flattened blob, because the
rules that matter are category rules over combined text; the session view shows
the parts — the message the person typed, and the system prompt the workflow
wrapped around it — because a reader wants the sentence they wrote, not their
sentence welded to a workflow's instructions.

## One key, many users

An app that serves many people through one agent key names the person each
request is for:

```
X-Prismor-Subject: user:<your id for them>
```

Findings, spend limits and token usage are then recorded for that user, a user
suspended in the console is refused (in enforce mode), and two users who open with the same words get separate sessions. With
full capture off, a request that trips no rule still sends its token usage,
which carries the user, time and model but no text.

The id is **asserted**: Prismor believes your app (see
[verified identity](identity-verification.md)). Send an opaque id rather than an
email address. The header is not passed on to the model provider. It is ignored
where something stronger already names the user: a virtual key with a `subject`,
`PRISMOR_SUBJECT`, or an enrolled device.

## Streaming

Refusing after the client has already read the bytes is not enforcement. Text
deltas stream through as they arrive. A `tool_use` content block is held from
its `content_block_start` until its `content_block_stop`, evaluated whole, and
then either released verbatim or replaced with a refusal at the same content
block index. The client never receives a complete tool call that policy denies.
The cost is that tool arguments arrive in one burst instead of streaming in.
A `tool_use` block that carries its input in `content_block_start` itself, with
no `input_json_delta` after it, is judged on that input.

The same rule covers every provider dialect: Anthropic content blocks, OpenAI
`tool_calls` deltas, and Gemini `functionCall` parts are folded into one
holdback path.

A provider may ignore `stream: true` and answer with one JSON object. That reply
is judged like any other whole reply. Inside a stream, enforce drops a frame that
holds JSON the proxy cannot read as one object, or a tool call in a shape it does
not know. Comments, empty frames, `[DONE]` and error frames pass.

## Google Gen AI

The Gemini API, Vertex, and the Gemini Enterprise Agent Platform all speak one
wire format, and the SDK documents the hook point itself -- a custom `base_url`
"for example, API gateway proxy server". One constructor argument; nothing else
about the agent changes.

Gemini differs from the other two in ways a proxy has to handle rather than
approximate:

| difference | handling |
|---|---|
| the model and the streaming *method* live in the path, not the body | `model_of()` / `is_streaming()` read the path for `google` |
| a proposed call is a `functionCall` part in `candidates[].content.parts[]` | `response_tool_calls("google", ...)` |
| a tool result is a `functionResponse` part | flattened into the screened prompt -- that is where an injected instruction rides in |
| streamed `functionCall` parts arrive **whole** by default, sometimes several in one chunk | judged, then forwarded; only a denied part is replaced, allowed calls beside it still run |
| with `streamFunctionCallArguments`, arguments arrive in `partialArgs` pieces | held until the call ends, put together and judged; enforce refuses a call that cannot be put together |
| remote MCP servers are declared in `tools[].mcpServers[]` | checked against `settings.egress` like any declared MCP server; a denied one is removed from the request |
| requests may spell it `functionResponse` or `function_response` (LiteLLM does) | both are read |
| refusals must parse as `google.genai.errors.APIError` | `error_body` emits `code` / `message` / `status` |
| a denied turn must not still claim it stopped to call a tool | `finishReason: STOP` once no call survives |

Gemini's non-generation paths (`:countTokens`, model listing, file uploads) are
named explicitly rather than left to the credential sniff, because a Gemini key
is a bare `x-goog-api-key` with no bearer and no `anthropic-version` to go on.

**Vertex and the Agent Platform** are the same format on a regional host, so
they are the `google` upstream with `base_url` overridden:

```json
{"upstreams": {"google": {"base_url": "https://us-central1-aiplatform.googleapis.com"}}}
```

Auth there is an OAuth bearer from ADC rather than an API key; pass-through mode
relays the client's own `Authorization` header unchanged.

**One limit.** `:streamGenerateContent` without `?alt=sse` answers with a single
long JSON array instead of SSE frames, which leaves no boundary at which to hold
a `functionCall` back -- that response cannot be screened. Every Gen AI SDK sets
`alt=sse`, so this reaches only hand-rolled clients: enforce refuses the request
rather than forwarding it unscreened, observe forwards and warns on stderr.

**What no proxy reaches.** An agent deployed to Agent Engine runs inside
Google's cloud; its model traffic never crosses a URL you control. The lever
there is that the deployed bundle is your own agent code plus its requirements
-- ship [`prismor[google-adk]`](frameworks-google-adk.md) in it and the
`before_tool_callback` governs it from the inside. Governance by inclusion, not
interception.

![A proposed Gemini functionCall denied, buffered and streamed](llm-proxy/gemini.png)

The same run as an animation: [gemini.gif](llm-proxy/gemini.gif).

## A2A (agent-to-agent)

The proxy also governs A2A traffic — the JSON-RPC protocol one agent uses to
hand a task to another. There is nothing new to run and no separate lane to
configure: A2A names its method (`message/send`, `message/stream`,
`tasks/send`, ...) in the JSON-RPC body, so the same endpoint serves both model
calls and agent-to-agent calls, and the proxy picks the lane per request. A model
API path such as `/v1/chat/completions` is always screened as model traffic, even
when the body carries A2A fields.

Point the calling agent's A2A client base URL at the proxy:

```python
from a2a.client import A2AClient          # or any A2A client
client = A2AClient(url="http://127.0.0.1:7080", ...)
```

```json
// proxy.json -- the "upstream" is the remote agent's A2A endpoint
{
  "upstreams": { "planner": { "base_url": "https://planner.agents.internal" } },
  "keys": { "psk_live_ops": { "subject": "user:ops", "upstream": "planner" } }
}
```

On each screened method the proxy pulls the text out of the message -- every
`TextPart`, and every `DataPart` (a data part is exactly where an injected
instruction or a leaked secret rides) -- and runs it through the same policy and
the same cloak masking as a model prompt. A blocked message comes back as a
JSON-RPC error the client parses (`error.code -32001`), not an HTTP crash:

```json
{"jsonrpc": "2.0", "id": "req-1",
 "error": {"code": -32001,
           "message": "Blocked by Prismor [prompt-injection]: injected instruction",
           "data": {"prismor": "policy_block"}}}
```

![An A2A message-send blocked as a JSON-RPC error, and a safe one passing](llm-proxy/a2a.png)

Secrets in the outbound message are masked before it reaches the other agent:
values in the cloak vault, and vendor-shaped keys (`sk-proj-…`, `sk-ant-…`,
`ghp_…`, `AKIA…`, an `aws_secret_access_key = …`) whether or not anyone vaulted
them. Text in the agent's reply is redacted on the way back. A streamed reply
(`message/stream`) is redacted the same way; the proxy collects it first, so it
arrives in one piece.

## Routes

| Screened | Not screened (refused in enforce, masked and forwarded in observe) |
|---|---|
| Anthropic messages and completions | message batches |
| OpenAI chat, completions, responses and compaction (also Azure) | batches, realtime, assistants and threads |
| Gemini `generateContent` and its streaming form | batches, Live, `/v1beta/interactions` |
| Bedrock `invoke`, `converse` and their streaming forms | |
| Vertex `rawPredict`, `streamRawPredict` | |
| Ollama `/api/chat`, `/api/generate` | Cohere `/v2/chat` |

Ollama's own API goes to the `ollama` upstream (`http://127.0.0.1:11434`),
whichever endpoint is called. For `/api/chat` and `/api/generate` the proxy asks
for one whole answer instead of a stream, so the reply arrives in one piece.
Embeddings and model lookups (`/api/embed`, `/api/embeddings`, `/api/tags`,
`/api/show`, `/api/version`, `/api/ps`) are forwarded with secrets masked.
Endpoints that change the model store (`/api/pull`, `/api/push`, `/api/create`,
`/api/copy`, `/api/delete`) are refused in enforce. A refusal on any of them is
`{"error": "..."}`, the shape Ollama's clients read.

```python
from ollama import Client

client = Client(host="http://127.0.0.1:7080")
```

## Managed endpoints (Bedrock, Vertex, Azure)

A managed model endpoint does not take a static API key, which is what kept the
proxy off most production fleets. Each upstream can now name how it
authenticates with `auth`:

```json
{
  "upstreams": {
    "bedrock": {
      "base_url": "https://bedrock-runtime.us-east-1.amazonaws.com",
      "auth": "aws-sigv4", "region": "us-east-1", "service": "bedrock"
    },
    "vertex": {
      "base_url": "https://us-central1-aiplatform.googleapis.com",
      "auth": "gcp-oauth"
    },
    "azure": {
      "base_url": "https://my-resource.openai.azure.com",
      "auth_header": "api-key", "api_key_env": "AZURE_OPENAI_KEY"
    }
  },
  "keys": { "psk_live_ops": { "subject": "user:ops", "upstream": "bedrock" } }
}
```

- **`aws-sigv4`** signs every request from `AWS_ACCESS_KEY_ID` /
  `AWS_SECRET_ACCESS_KEY` (and `AWS_SESSION_TOKEN` when assuming a role).
  `region` is read from the hostname when you do not name it. The screened,
  cloak-masked body is what gets signed, so masking a secret never invalidates
  the signature.
- **A client that signs for AWS itself** (no `auth` on the upstream) works as long as
  the proxy has nothing to change. If a secret has to be masked or content
  removed, the client's signature no longer matches: enforce refuses the request,
  and observe sends the original with a warning. Use `aws-sigv4` to avoid both.
- **`gcp-oauth`** borrows a short-lived Google token: the GCP metadata server
  when the proxy runs on GCP, otherwise `gcloud auth print-access-token`. It is
  cached until shortly before it expires. If you mint tokens another way, keep
  using the plain static path with `api_key_env`.
- **Azure** needs no new mode — it is the ordinary static swap under a
  different header name (`api-key`).

These are *screened*, not merely signed. Bedrock's `InvokeModel` carries the
model's own body: Anthropic messages for Claude, chat completions for models such
as gpt-oss, Converse events for a Nova stream. The proxy reads whichever of these
shapes the reply has. Azure's `/openai/deployments/<d>/chat/completions` is screened
as OpenAI.

A refused Bedrock call reaches an AWS SDK as `AccessDeniedException` with the
reason as its message.

The AWS SDK for JavaScript calls Bedrock over HTTP/2, which the proxy does not
speak (every call fails with a protocol error). Give the client an HTTP/1.1
handler:

```js
import { BedrockRuntimeClient } from "@aws-sdk/client-bedrock-runtime";
import { NodeHttpHandler } from "@smithy/node-http-handler";

const client = new BedrockRuntimeClient({
  region: "us-east-1",
  endpoint: "http://127.0.0.1:7080",
  requestHandler: new NodeHttpHandler(),
});
```

Bedrock's `invoke-with-response-stream` answers in AWS event-stream framing
rather than SSE. The proxy decodes each message, runs the Anthropic event or chat
completions chunk inside it through the same stream screen (tool calls held and judged, text masked) and
re-encodes what it releases with fresh CRCs. A message with a broken CRC or an
undecodable payload ends the stream in enforce mode instead of being forwarded.

## Virtual keys

With `keys` configured, a client presents a Prismor key and the proxy swaps in
the real provider credential on the way upstream. The agent never holds a
provider key, so revoking its access is an edit to one file rather than a
rotation across every machine that ever ran it. An unrecognized key is refused
with `401` — it does not fall back to pass-through.

Put the Prismor key wherever the SDK already puts a provider key:
`Authorization: Bearer` (OpenAI), `x-api-key` (Anthropic), `x-goog-api-key` or
`?key=` (Gemini), or `api-key` (Azure OpenAI).

With no `keys` configured the proxy relays whatever credential the client sent.
That is the local-developer mode: it governs behavior without asking anyone to
re-plumb credentials first.

`$PRISMOR_HOME/proxy.json`:

```json
{
  "upstreams": {
    "google": {"base_url": "https://us-central1-aiplatform.googleapis.com"},
    "anthropic": {
      "base_url": "https://api.anthropic.com",
      "api_key_env": "ANTHROPIC_API_KEY",
      "auth_header": "x-api-key",
      "fallback": ["bedrock"]
    }
  },
  "keys": {
    "psk_live_example": {"subject": "user:alice", "upstream": "anthropic"}
  }
}
```

The real credential is read from the environment variable named by
`api_key_env`. Never put a provider key in this file.

### Keys for one task

A key can be made to live for one task. Add `expires` (epoch seconds or ISO
8601), `max_usd` and `task` to its entry, or let `prismor proxy mint` do it:

```bash
prismor proxy mint --task checkout-fix-42 --ttl 2h --max-usd 10
```

It prints the key on stdout (the expiry and budget go to stderr) and adds the
entry to `proxy.json`; a running proxy picks it up on its next request, no
restart. Hand that key to the agent as its `ANTHROPIC_API_KEY` /
`OPENAI_API_KEY`. The agent never holds the provider key, and the Prismor key
dies on its own.

- **Expired** keys get `401`; a key whose spend has reached `max_usd` gets
  `429`. A key with an unreadable `expires` or `max_usd` is refused.
- **Task on every event.** The key's `task` is recorded as `metadata.task` on
  each prompt and proposed-tool-call event, so one filter finds the run that
  went wrong. The subject defaults to `task:<id>`.
- **Spend** is each priced turn's cost, kept in `proxy-spend.json` beside the
  config (hashed key ids, not keys), so a restart does not reset it. The cap is
  checked before a request, so the turn that crosses it still completes. A turn
  from a model with no price adds nothing. A streamed reply that Prismor cuts off
  for reaching a [spend budget](prismor-runtime.md#allowed-models-and-spend-budgets) is charged with an estimate;
  one that ends early for any other reason, before its usage frame, adds nothing.
- `mint` removes keys that expired more than a day ago. Revoking one early is
  deleting its line.

### Adapting a client you can't change

A hosted client sends a fixed request shape that the model may refuse. A key's
optional `body` rule rewrites the request after screening and before it goes
upstream, so policy still judges what the client sent:

```json
"pk_el_…": {
  "subject": "elevenlabs:Acme Support", "upstream": "openai",
  "body": {
    "rename": {"max_tokens": "max_completion_tokens"},
    "drop": ["temperature"],
    "set": {"reasoning_effort": "none"}
  }
}
```

`rename` moves a field (keeping an existing target), `drop` removes one, and
`set` overwrites. `prismor elevenlabs connect` writes this rule for GPT-5-era
models: ElevenLabs always sends `max_tokens` and `temperature: 0`, and
`gpt-5.6-luna` refuses both, along with function tools on chat completions
unless reasoning is off.

### Local OpenAI-compatible backends

Ollama, vLLM, LM Studio, LocalAI and similar servers use the OpenAI-compatible
wire format. Point the `openai` upstream at the server's base URL:

```json
{
  "upstreams": {
    "openai": {"base_url": "http://host.docker.internal:11434"}
  }
}
```

The proxy preserves the normal `/v1/...` paths, so the client configuration
does not change. Keep the base URL reachable from the machine running Prismor.

When an upstream returns `401` or `403`, the proxy relays that response and
adds `X-Prismor-Upstream` plus `X-Prismor-Upstream-Status` headers. A response
with those headers came from the configured provider; a Prismor policy refusal
is generated by Prismor and has its own policy error body. When no upstream can
be reached the proxy answers `502` as a server error
(`prismor_upstream_error` in the OpenAI shape, `api_error` in Anthropic's),
never as a policy block.

A client that cannot show an HTTP error, such as a voice platform, can send
`X-Prismor-Refusal: spoken` (and optionally `X-Prismor-Refusal-Text`). A refused
Chat Completions or Responses turn then comes back as a normal `200` reply in
which the assistant says no.

`fallback` names upstreams to try when the primary fails to connect or returns
5xx, for buffered requests.
An A2A call never falls back: a fallback would be another agent, one the
connection check never looked at. It goes to the agent it named, and that
agent's 5xx comes back as it was sent.

## Workspace

The proxy reads policy and stores its sessions in `$PRISMOR_HOME/surfaces/proxy`
unless `--workspace` says otherwise, and it does not scan instruction files
(`CLAUDE.md`, `AGENTS.md`) near that directory at all. Both follow from what
this surface is: a long-lived server governing an agent it does not host,
usually in another container. The files beside its own workspace describe the
machine it runs on, not the traffic it judges -- and a security project's
instruction file quotes the attack strings its own rules match, as does the one
$PRISMOR_HOME ships, so scanning them refused every request with
`source: project_memory`, benign traffic included. That is not a weaker check;
it is a check on the wrong subject. `--workspace` still points the proxy at a
specific repo's policy for anyone who means it.

Scripts are the exception. `bash deploy.sh` or `make deploy` is judged by what
the file runs, and the file is in the agent's directory, not the proxy's. A
proxy on its own workspace and bound to loopback reads that directory from the
request: Claude Code names it in its system prompt ("Primary working
directory"), Codex in its environment context. It is used only to find the
scripts a command runs, inside that directory, never `/` or your home
directory itself. A proxy started with `--workspace`, or listening on a
non-loopback address, does not do this.

## Governing n8n (and other hosted builders)

There is a full walkthrough with screenshots in [n8n.md](n8n.md). The short
version:


n8n runs its agents inside a container and offers no hook, no MCP client for a
stdio server, and no SDK to import -- the exact case this surface exists for.
Point the OpenAI credential's **Base URL** at the proxy and change nothing else
on the canvas:

```bash
prismor proxy --mode enforce --host 0.0.0.0            # reachable from the container
# n8n -> Credentials -> OpenAi account -> Base URL:
#   http://host.docker.internal:7080/v1
```

Every turn is then screened, and a tool the model proposes is judged before n8n
executes it. Bind beyond loopback only on a trusted network, or put TLS in
front.

## Governing ElevenLabs voice agents

ElevenLabs agents take a **Custom LLM** URL, so the same lever works from
ElevenLabs' cloud — over a public https URL rather than a container network.
`prismor elevenlabs connect --all --proxy-url https://…` does the wiring,
including two settings that matter for voice: it turns off the backup LLM
(which would otherwise answer without the proxy whenever it errors) and asks
for spoken refusals, so a blocked turn is a sentence the caller hears rather
than a rule id read aloud. Walkthrough: [elevenlabs.md](elevenlabs.md).

## Running it as a service

It is a long-lived server, so it wants a supervisor, a volume for
`$PRISMOR_HOME`, and somewhere for its findings to go.
[deploy-docker.md](deploy-docker.md) has an image, a compose file that stands
it up beside n8n, and the sink and enrollment configuration that make its
sessions visible in the console.

## Turning it on for enrolled devices

An org admin can route every enrolled laptop from the console: open the policy,
tick **Route Claude Code and Codex through the local Prismor proxy** under Model
proxy, and publish. In the policy file it is:

```yaml
settings:
  llm_proxy:
    enabled: true
```

It is read only from the signed org policy. A repo's or a user's own
`policy.yaml` cannot turn it on or off.

**On.** The next session start or prompt picks up the policy, starts a proxy in
the background (port 7081, or a free one if that is taken) and, once the proxy
has proved it is ours, sets `env.ANTHROPIC_BASE_URL` in Claude Code's
`settings.json` and `openai_base_url` in Codex's `config.toml`, in every account
folder. A session that is already open keeps its direct connection until it is
restarted. That includes the session that picked up the policy.

**Logins.** Nothing changes: the proxy passes on the login each agent sends,
Claude and ChatGPT subscriptions included. It does not read
`~/.prismor/proxy.json`, so your own upstreams and virtual keys stay separate.

**What it does.** It runs in observe mode: secrets, and personal data
when the org policy enforces [PII masking](pii.md), are masked on the way out, and
org-signed blocks (a disabled agent, egress, data boundary) apply. Tool calls are
still blocked by the hooks, as before.

**If it stops.** The agents stop too. Their config still names the proxy, so model
calls fail instead of going out unscreened. The next prompt or tool call starts it
again, and `~/.prismor/proxy-route.log` says why if it cannot start.

**Off.** Clearing the setting, revoking the device, `prismor logout` or removing
the global hooks takes out only the values Prismor wrote and keeps any other edit
made since. For Codex that is the base URL and, where this Python cannot read
compressed requests, `enable_request_compression = false`. An idle device restores itself within about a minute. The proxy keeps
serving sessions that still hold its address, and exits after 8 hours unused. If
the cached policy cannot be verified, no config changes in either direction and a
proxy already in use is kept running.

**Which devices are routed.** The Devices page and `prismor status` show a state
per agent. It comes from traffic: a tool call from a session the proxy never saw
means that session went around it.

| State | Meaning |
|---|---|
| `routed` | the proxy served its sessions in the last 24 hours |
| `waiting` | set up, no session yet |
| `partial` | in the last hour some sessions went around the proxy, or one account folder is not set up |
| `bypassed` | every session it saw went around the proxy |
| `custom_url`, `cloud_provider` | left alone: it has its own base URL, or uses Bedrock, Vertex, Foundry or another Codex provider |
| `not_started` | the proxy never came up on this device, so nothing was changed and its agents still connect directly |
| `no_hook` | no machine-wide Prismor hook, so nothing would restart the proxy |
| `compressed` | this Python cannot read compressed requests (needs 3.14 or `zstandard`), and Codex's config pins `enable_request_compression` to true or writes `features = { ... }` on one line, which Prismor does not edit |
| `unreadable` | its config file does not parse |

**Limits.**

- Claude Code turns off `/remote-control` and the claude.ai connectors when it has
  a base URL.
- OpenCode and Gemini CLI are not routed yet.
- The Claude desktop app sets its own base URL and ignores this one; its sessions
  show as `bypassed`.
- A repo whose `.claude/settings.json` sets a base URL outranks the user's file for
  sessions in that repo. They show as `bypassed` too.
- A gateway exported in the shell (`ANTHROPIC_BASE_URL`) is left alone if it was
  there before routing began. Exported later, it is overridden by Claude Code's own
  settings file: put it in `settings.json` instead.
- People can edit their own config files. The next session start or the proxy's own
  check, every 30 seconds, puts the value back, unless they set another base URL.

## Modes and failure

`--mode observe` (default) evaluates and logs but never blocks. `--mode enforce`
blocks. An engine *error* refuses in enforce mode and forwards in observe mode,
matching the MCP gateway: a broken engine must not become a silent allow. The same
goes for masking: if the secrets in a request cannot be masked, enforce refuses it
and observe forwards it with a line on stderr. A reply is passed on either way, since
the provider already has that text.

## When to use it, and when not to

Reach for the proxy when the agent supports nothing else — no hooks, no MCP, no
SDK adapter. It is the widest net by deployment, and the narrowest by
visibility: it sees only what the agent routes through a model API. An agent
that runs a shell command without asking the model first is invisible to it,
which a hook would catch. Where both are available, run hooks; the proxy is the
fallback and the second layer, not the replacement.

When one agent has both, the proxy also reads what the hooks recorded for that
run, if both use the same workspace (as `prismor proxy -- <agent>` does). An
untrusted page the hooks saw therefore counts when the proxy judges the next
call. Hooks do not read the proxy's record. An ordered tag rule whose earlier
steps were all seen only by the hooks is left to the hooks.

See [governance surfaces](governance-surfaces.md) for the full comparison and
[the decision contract](decision-contract.md) for the event and verdict shapes
every surface shares.
