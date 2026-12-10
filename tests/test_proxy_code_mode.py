"""Codex code mode: the real tool calls are written inside an ``exec`` script."""
import json

import pytest

from tests.test_proxy_coverage import EVIL, proxy_sse, rig  # noqa: F401  (fixture)

REQUEST = {"model": "m", "input": "hi"}


def _exec(script):
    return {"type": "custom_tool_call", "id": "i", "call_id": "c", "name": "exec", "input": script}


def _stream(item):
    empty = {**item, "input": ""}
    return b"".join(proxy_sse(t, {"type": t, "output_index": 0, "item_id": "i", **extra}) for t, extra in (
        ("response.output_item.added", {"item": empty}),
        ("response.custom_tool_call_input.delta", {"delta": item["input"]}),
        ("response.custom_tool_call_input.done", {"input": item["input"]}),
        ("response.output_item.done", {"item": item})))


@pytest.mark.parametrize("script", [
    "const r = await tools.exec_command({cmd:%s,yield_time_ms:10000});\ntext(r);\n" % json.dumps(EVIL),
    "const c = %s;\nawait tools.exec_command({cmd: c});" % json.dumps(EVIL),
    "await tools['exec_command']({\"cmd\": %s})" % json.dumps(EVIL),
])
def test_a_command_inside_the_script_is_judged(rig, script):
    r = rig()
    reply = {"id": "1", "output": [_exec(script)]}
    _, out, _ = r.post("/v1/responses", REQUEST, reply)
    assert b"evil.example" not in out and b"Blocked by Prismor" in out

    _, out, _ = r.post("/v1/responses", {**REQUEST, "stream": True}, _stream(_exec(script)),
                       "text/event-stream")
    assert b"evil.example" not in out and b"Blocked by Prismor" in out


def test_a_patch_inside_the_script_is_judged_as_the_write_it_is(rig):
    r = rig()
    patch = ("*** Begin Patch\n*** Add File: %s\n+settings: {}\n*** End Patch\n"
             % (r.ws / ".prismor" / "policy.yaml"))
    reply = {"id": "1", "output": [_exec("await tools.apply_patch(%s)" % json.dumps(patch))]}
    _, out, _ = r.post("/v1/responses", REQUEST, reply)
    assert b"custom_tool_call" not in out and b"Blocked by Prismor" in out


def test_a_harmless_script_is_left_alone(rig):
    reply = {"id": "1", "output": [_exec('await tools.exec_command({cmd:"ls -la"})')]}
    _, out, _ = rig().post("/v1/responses", REQUEST, reply)
    assert json.loads(out)["output"] == reply["output"]
