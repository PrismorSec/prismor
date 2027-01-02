# MCP Hub: from server to governed endpoint

> **Prismor console feature.** This page needs a Prismor console account; the
> open-source runtime on its own does not include it.
> [Sign in to the console](https://prismor.dev/sign-in), then connect this
> machine as described in [Connecting to the platform](connecting-to-the-platform.md).

This guide walks through the console's **MCP Hub**, from adding an MCP server to
an agent calling it through a governed URL. It uses
[DeepWiki](https://mcp.deepwiki.com), a public server that needs no key, so
every step can be repeated as written.

By the end you will have:

1. a server in your registry, with gateway settings and tool rules,
2. a tool call tested from the console,
3. a hosted endpoint that an agent connects to with one command,
4. a switched-off tool that the agent can't see or call, with the blocked
   attempt in the activity log.

Hosted endpoints, and switching servers or tools off from the console, need a
Team or Enterprise plan. The rest of this page also works with the local gateway
on any plan. See
[MCP Gateway](mcp-gateway.md) for the CLI side.

## 1. Your registry

Open **MCP Hub** in the console. *Your registry* lists every MCP server your
organization has added. Each card shows the tool prefix agents see
(`cfdocs__*`), whether the server is remote (a URL) or local (a command), how
many tools it has, and which hosted endpoints serve it. The switch on a card
turns the whole server on or off for everyone.

![The MCP Hub registry: server cards with their prefix, type, tool count and hosted endpoints](mcp-hub/registry.jpg)

The *Recommended* tab lists well-known apps to add in one click, and
*Import .mcp.json* adds the servers from an MCP config file you already have.

Some apps need a sign-in instead of a key. Sign in from the server's card or page:
hosted endpoints use the team account, and your own endpoint key and console tests
use your personal sign-in when you have one.

## 2. Add a server

Click **Add a custom MCP** for a server you run, or one that is not in
*Recommended*.

**URL or command.** Where the server is: a URL for a remote server, or the
command that starts a local one, such as
`npx -y @modelcontextprotocol/server-github`.

**Name.** Filled in from the URL or command; change it if you like. It also sets
the tool prefix, so agents see each tool as `<name>__<tool>`. The prefix can't
be changed after the server is added.

**Needs an API key?** Open this if the server wants a key. For a URL, write one
header per line, such as `Authorization: Bearer ...`. For a command, write one
`KEY=value` per line. They are encrypted at rest and never shown again.

**Keep it off until I've checked its tools** adds the server switched off for
everyone. Look through its tools, then turn it on from its page.
This needs a Team or Enterprise plan.

![The form: URL https://mcp.deepwiki.com/mcp, with the name deepwiki filled in](mcp-hub/add-custom.jpg)

Click **Add** and the server's page opens. Everything else is there, and can be
changed at any time: gateway settings and labels, which tools are on, and the
hosted endpoints that serve it (*Endpoints* tab).

## 3. The server page

*Overview* shows calls and blocks over the last 30 days, and an *About* card
with a copy button on each value:
the name, the name agents see (`deepwiki__<tool>`), and the URL or command.

![The DeepWiki server page: Overview with call counts and the About card](mcp-hub/server-overview.jpg)

Below it, *Gateway settings* tune how the gateway talks to this server:

| Setting | What it does |
|---|---|
| Cache the tool list | Reuse the tool list for this many seconds instead of asking the server each time. Dropped as soon as the server says its tools changed. |
| Call timeout | How long one tool call may take before the gateway gives up. 300 seconds by default. |
| Max body size | A call whose arguments, or a reply, is bigger than this fails with a clear error. |
| Log payloads | Keep each call's arguments and result, after secrets are redacted, in the activity log. Off keeps only who called what and the verdict. |
| Forward client headers | Headers copied from the caller's request to the server on hosted endpoints. `Authorization`, `Cookie`, `Host`, `Content-Length` and `Mcp-Session-Id` are never forwarded. |
| Managed session | The gateway keeps the server's MCP session and starts a new one if it expires. Turn it off for servers that reject sessions. |
| AWS SigV4 signing | Sign every request with AWS credentials, for MCP servers behind API Gateway, Lambda URLs or Bedrock AgentCore. |

![Gateway settings: cache, timeout, max body, log payloads, forwarded headers, managed session, SigV4](mcp-hub/gateway-settings.jpg)

## 4. Tools and access

The *Tools & access* tab controls what agents can use. Changes reach every
hosted endpoint and local gateway within about 30 seconds.

- **Switch a tool off** and agents stop seeing it in their tool list. A call to
  it anyway is blocked and logged. *Everyone* applies to the whole
  organization; *One person* applies to a single user's calls.
- **Turn off by pattern**: `*delete*` switches off every tool whose name
  matches.
- **Rename** a tool to change the name or description agents see. Policy rules
  and switches keep using the server's own name, so a rename never gets a tool
  past a rule.

![Renaming ask_wiki_question to ask_repo; rules keep using the original name](mcp-hub/tools-rename.jpg)

## 5. Test a tool

The *Test* tab calls one tool on the server right now, from Prismor, with the
secrets stored for it. Pick a tool; the arguments box starts with the tool's
required fields. Click **Run** to see the result and how long it took. Test
calls skip the gateway's policy, since they check that the server works, and
each one is recorded in the audit log. Results larger than 64 KB are cut, and
the panel says so.

![Test tab: read_wiki_structure on modelcontextprotocol/python-sdk, OK in 561 ms](mcp-hub/test-tab.jpg)

*Call it from code* gives the same call as cURL, Node and Python snippets that
go through a hosted endpoint, so they run under policy like any agent.

## 6. Create a hosted endpoint

A hosted endpoint is one MCP URL, run by Prismor, that serves the servers you
pick. Nothing is installed on the machine that uses it, and server secrets stay
on Prismor's side.

In MCP Hub, open the *Hosted endpoints* tab and click **Spin up MCP instance**.

![The Hosted endpoints table: each endpoint, its servers, keys, activity and mode](mcp-hub/hosted-endpoints.jpg)

Give it a label, pick its servers, and optionally bind it to one person so
their own tool rules apply. Then click **Create**.

![Creating docs-research with the cfdocs and deepwiki servers](mcp-hub/spin-up.jpg)

The key is shown once, ready to paste into a coding agent (Claude Code, Cursor,
VS Code, Windsurf, Codex, Gemini CLI or any client that reads `.mcp.json`) or an
app (the Claude app, ChatGPT, Grok or Muse). Pick yours and follow the steps.
The key is the credential, so store it like a secret. It is sent as an
`Authorization` header, so it stays out of the URL. ChatGPT is the exception:
its form has no place for a key, so its URL contains it.

![team-tools is live: the Claude app steps, with the URL and a made-up key to paste](mcp-hub/endpoint-url.jpg)

Connect an agent:

```bash
claude mcp add --transport http prismor https://<your-endpoint>/mcp \
  --header "Authorization: Bearer <key>"
```

In the Claude app, open **Customize**, then **Connectors**, press **+** and choose
**Add custom connector**. Paste the URL, choose **API key** as the sign-in method,
send it as **Authorization: Bearer**, and paste the key. On a Team or Enterprise
plan, an owner adds it under **Organization settings**, then **Connectors**.

Any other MCP client takes the same URL and header:

```json
{
  "mcpServers": {
    "prismor": {
      "type": "http",
      "url": "https://<your-endpoint>/mcp",
      "headers": { "Authorization": "Bearer <key>" }
    }
  }
}
```

A client that can't send headers can use the older form with the key in the
path, `https://<your-endpoint>/mcp/<key>`.

The agent now sees one connector with every tool from the endpoint's servers:
`cfdocs__search_cloudflare_documentation`, `deepwiki__ask_wiki_question`, and
so on. To give each person, device or agent their own key on the same endpoint,
expand it in the table. Their calls are then attributed to them, and each key
can be revoked on its own.

## 7. Watch it work

Back on the server page, switch **read_wiki_contents** off for everyone. Within
30 seconds the agent's tool list drops it. If the agent calls it anyway, the
gateway blocks the call before it reaches DeepWiki and returns the reason as
the tool result:

```
Blocked by Prismor: [high] [agent:guide] Tool 'mcp__deepwiki__read_wiki_contents' is denied (org scope) (rule: org-tool-deny)
```

The *Tools & access* tab now shows each tool's calls in the last 30 days, and
*Recent activity* lists every call, with the blocked one marked. *All activity*
opens the full log in Activity.

![Tools & access after a few agent calls: read_wiki_contents off, its call marked blocked](mcp-hub/tools-activity.jpg)

Every call through an endpoint is also checked against your organization's
policy, and every result is screened before the model sees it: secrets are
masked, and a flagged result (a prompt injection, say) is withheld and replaced
with the reason.

## 8. Resources and prompts

The gateway passes MCP resources and prompts through as well as tools.
Resources keep their URIs; prompts are named `<prefix>__<prompt>`, like tools.
Reading a resource or getting a prompt goes through the same policy as a tool
call, so switching a server off covers all three, and what comes back is
screened the same way.

## Tool decision webhook

An endpoint can ask your own server about each tool call before it runs. Open
the endpoint, go to **Policies**, and fill in **Tool decision webhook**:

- **URL.** Your receiver. It must be `https` and reachable from the internet.
- **Timeout.** 100 to 5000 ms. The default is 3000.
- **Fallback.** Required. It decides what happens when your server times out,
  answers with a status other than 200, or sends a reply Prismor can't read:
  *Block the call* or *Let the call run*. Prismor never retries, because the
  agent is waiting on the call.
- **Also check results.** Also sends each result to your server before the
  agent sees it.

**Turn on** shows a signing secret once. **Send test** sends a sample call and
shows how a real call would be handled. Endpoints pick up a change within 30
seconds.

Prismor POSTs each call as JSON. Requests are signed like the console's other
webhooks: `X-Prismor-Signature` is
`v1=hex(HMAC_SHA256(secret, "<X-Prismor-Timestamp>.<raw body>"))`, and
`X-Prismor-Event` is `tool.before` or `tool.after`.

```json
{"event": "tool.before", "delivery_id": "whd_...", "created_at": "...",
 "data": {"endpoint_id": "...", "session_id": "...", "subject": "user:...",
          "client": "claude-code", "server": "deepwiki", "tool": "ask_question",
          "arguments": {"repoName": "facebook/react", "question": "..."}}}
```

Answer with HTTP 200 and one of these:

```json
{"action": "continue"}
{"action": "block", "message": "Questions about this repo need a ticket id."}
{"action": "continue", "override": {"arguments": {"repoName": "facebook/react", "question": "..."}}}
```

After a call, a `tool.after` request carries `data.result`. There, `override`
takes `{"result": {"content": [{"type": "text", "text": "..."}]}}` instead.

The agent reads a block's message as the tool result:

```
Blocked by Prismor: [high] tool-webhook before: block (rule: tool-webhook)
Questions about this repo need a ticket id.
```

Your webhook runs first, then Prismor's policy checks the arguments that will
actually run, so an override can't get around a rule. This means your webhook
also sees calls that Prismor then blocks. Tools left out of the endpoint are
never sent to it. Every decision is logged on the call in Activity as rule
`tool-webhook`, with the outcome in the title, for example
`tool-webhook before: fallback block (timeout)`. For the runtime details, see
[MCP Gateway](mcp-gateway.md#tool-decision-webhook).

## Turning things off

- **A tool**: its switch on *Tools & access*.
- **A server**: the *Enabled* switch on its page or card. Its secrets and
  settings are kept.
- **An endpoint, or one person's key**: revoke it in the *Hosted endpoints*
  table. Clients get `403 invalid or revoked instance key` within 30 seconds.
- **Observe instead of block**: each endpoint's *Mode* switches between
  enforce (the default) and observe, which logs violations without blocking.

## Run it locally instead

Every server page ends with a *Run it through the gateway* block: the entry for
`~/.prismor/mcp-gateway.json`. Run `prismor mcp-gateway install` and your local
agents use the same registry, tool switches and policy, with secrets kept on
your machine. Servers that drive a browser, such as Playwright, only run
locally. See [MCP Gateway](mcp-gateway.md).
