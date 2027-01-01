# Amazon Bedrock AgentCore

Prismor checks tool calls made by agents on Amazon Bedrock AgentCore before they
run, and refuses the ones your policy blocks. It attaches at two points, and you
can use either or both:

| Point | What it sees | Setup |
|---|---|---|
| **Gateway REQUEST interceptor** | Every MCP `tools/call` through one AgentCore Gateway, from any agent, framework or client that uses it | One change to the gateway |
| **Harness `beforeToolCall` hook** | Every tool a managed harness runs: built-in shell and file tools, remote MCP, gateway tools, inline functions | One change to the harness |

Both run the same Lambda handler, `prismor.runtime.agentcore.lambda_handler`, and
the same policy, rules and console views as your other agents. Calls show in the
console under the agent `agentcore`, named after the gateway
(`PRISMOR_AGENTCORE_NAME`, default "AgentCore gateway") or the harness.

AgentCore has no "ask": a call your policy would send for approval is refused,
with a reason that says so. If Prismor can't check a call, the call is refused.

## 1. Deploy the Lambda in your account

Python 3.12 Lambda, with `prismor` in the deployment package or a layer:

```bash
pip install prismor -t package/
cd package && zip -qr ../prismor-agentcore.zip . && cd ..
aws lambda create-function --function-name prismor-agentcore \
  --runtime python3.12 --handler prismor.runtime.agentcore.lambda_handler \
  --zip-file fileb://prismor-agentcore.zip --timeout 10 --memory-size 1024 \
  --role <a basic Lambda execution role> \
  --environment "Variables={PRISMOR_EVAL_URL=<your eval URL>,PRISMOR_EVAL_KEY=<your eval key>}"
```

`PRISMOR_EVAL_URL` and `PRISMOR_EVAL_KEY` come from **Agents → SDK & deployed agents
→ Hosted evaluation** ([hosted-evaluation.md](hosted-evaluation.md)): each call is
checked by your org's hosted evaluator. Without hosted evaluation, set
`PRISMOR_AGENT_KEY` instead and the Lambda checks calls itself against your org's
signed policy.

## 2a. Attach it to a gateway

`UpdateGateway` replaces the whole gateway configuration, so copy the current one
and add the interceptor, or you lose your Cedar policy engine, WAF and KMS settings:

```python
import boto3
c = boto3.client("bedrock-agentcore-control")
g = c.get_gateway(gatewayIdentifier=GATEWAY_ID)
keep = ["name", "roleArn", "protocolType", "authorizerType", "authorizerConfiguration",
        "description", "protocolConfiguration", "policyEngineConfiguration", "kmsKeyArn",
        "wafConfiguration", "customTransformConfiguration", "exceptionLevel"]
args = {k: g[k] for k in keep if g.get(k) is not None}
existing = g.get("interceptorConfigurations", [])
if any("REQUEST" in i["interceptionPoints"] for i in existing):
    raise SystemExit("This gateway already has a REQUEST interceptor; AgentCore allows one.")
args["interceptorConfigurations"] = existing + [{
    "interceptor": {"lambda": {"arn": PRISMOR_LAMBDA_ARN}},
    "interceptionPoints": ["REQUEST"],
    "inputConfiguration": {"passRequestHeaders": True},
}]
c.update_gateway(gatewayIdentifier=GATEWAY_ID, **args)   # then wait for status READY
```

Give the gateway's service role `lambda:InvokeFunction` on the Lambda.
`passRequestHeaders` lets Prismor attribute each call to the person in the
gateway's bearer token (`email`, else `sub`); on an `AWS_IAM` gateway the
caller's role ARN is used.

A gateway takes one REQUEST interceptor. If yours already has one, chain the two:
call the other one from your own interceptor, or run Prismor as the harness hook
instead.

## 2b. Attach it to a harness

```python
c = boto3.client("bedrock-agentcore-control")
h = c.get_harness(harnessId=HARNESS_ID)
hooks = h.get("hooks", []) + [{"beforeToolCall": {
    "name": "prismor",
    "target": {"lambda": {"arn": PRISMOR_LAMBDA_ARN, "timeoutSeconds": 10, "failureMode": "deny"}},
}}]
c.update_harness(harnessId=HARNESS_ID, hooks=hooks)   # hooks replaces the list: keep the old ones
```

Give the harness execution role `lambda:InvokeFunction` on the Lambda. Up to 20
hooks run together and any deny wins, so Prismor can sit next to other checks.
The harness sends no end-user identity, so calls are attributed to the harness
and its session.

## What is checked

- **Gateway:** each `tools/call` is screened as an MCP call to
  `mcp__<target>__<tool>` (AgentCore names tools `<target>___<tool>`), so a
  console tool deny such as `mcp__crm__*` and every rule on tool arguments
  apply. `tools/list` and other methods pass. A refusal returns HTTP 403 with a
  JSON-RPC error whose message starts "Blocked by Prismor".
- **Harness:** each call is typed from its tool and argument names like an SDK
  adapter call: a `command` is a shell command, a single path is a file read or
  write, a URL is a network call.

## Limits

- Only MCP gateway targets are screened. HTTP, Runtime and inference targets
  (`http` payloads) pass unchanged.
- The RESPONSE interception point passes responses through unchanged: tool
  output is not screened at the gateway yet.
- Not yet run against a live AgentCore account. The interceptor and hook shapes
  follow the AWS developer guide and API reference as of 2026-12-15.
