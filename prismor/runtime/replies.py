"""What the model said back: one ``assistant_response`` event per turn.

Every hooked agent already hands its hooks the final reply of a turn (Claude
and Codex ``Stop.last_assistant_message``, Cursor ``afterAgentResponse.text``,
Gemini ``AfterAgent.prompt_response``, Windsurf ``post_cascade_response``), but
Prismor recorded prompts and tool calls only, so a session trail showed what
the agent did and never what it told the person. Copilot CLI is the exception:
no hook carries the reply, so it is read from the session's ``events.jsonl``.

Reasoning is best effort. Only Cursor sends it on a hook
(``afterAgentThought``); for Claude, Codex and Copilot it is read from the tail
of the agent's own transcript, from the turn's start to its end.

Replies are recorded in observe mode and never answered: a non-zero exit or a
decision on Claude ``Stop`` or Gemini ``AfterAgent`` makes the agent keep
going, which is the opposite of recording what it said.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

#: Characters of reply (same cap as tool output) and of reasoning kept per
#: event. Together they stay under the console's 16 KB detail limit, past which
#: the whole detail is dropped (prismor-web lib/telemetry-scrub.ts).
_TEXT_LIMIT = 8000
_REASONING_LIMIT = 4000
#: Bytes of transcript read back from the end to find this turn's reasoning.
# ponytail: tail window, so reasoning older than the last 512 KB of a very long
# turn is dropped; keeping a read offset per session lifts that.
_TAIL_BYTES = 512_000

#: The hook event that carries the turn's reply, per agent.
REPLY_EVENTS: Dict[str, frozenset] = {
    "claude": frozenset({"Stop", "StopFailure"}),
    "codex": frozenset({"Stop"}),
    "cursor": frozenset({"afterAgentResponse", "afterAgentThought"}),
    "gemini": frozenset({"AfterAgent"}),
    "windsurf": frozenset({"post_cascade_response"}),
    # PascalCase Stop is Claude-shaped (hook_event_name, transcript_path to
    # events.jsonl) but has no reply text; camelCase agentStop names no event.
    "copilot": frozenset({"Stop"}),
}


def _event_name(agent: str, payload: Dict[str, Any]) -> str:
    if agent == "windsurf":
        return str(payload.get("agent_action_name") or "")
    return str(payload.get("hook_event_name") or payload.get("hookEventName") or "")


def is_reply(agent: str, payload: Dict[str, Any]) -> bool:
    return _event_name(agent, payload) in REPLY_EVENTS.get(agent, ())


def _tail_rows(path: str) -> List[Dict[str, Any]]:
    """The JSON rows in the last ``_TAIL_BYTES`` of a JSONL file; [] on any error."""
    try:
        p = Path(os.path.expanduser(path))
        size = p.stat().st_size
        with p.open("rb") as fh:
            fh.seek(max(0, size - _TAIL_BYTES))
            chunk = fh.read()
    except (OSError, TypeError, ValueError):
        return []
    lines = chunk.decode("utf-8", errors="replace").split("\n")
    if size > _TAIL_BYTES:
        lines = lines[1:]  # first line is cut mid-row
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _after_last(rows: List[Dict[str, Any]], is_start) -> List[Dict[str, Any]]:
    """Rows after the last one ``is_start`` matches (all rows when none does)."""
    for i in range(len(rows) - 1, -1, -1):
        if is_start(rows[i]):
            return rows[i + 1:]
    return rows


def _claude_turn_start(row: Dict[str, Any]) -> bool:
    # A person's prompt, not a tool result (also a "user" row) or harness meta.
    # Hook feedback is meta but still starts a turn (attribution.stop_hook_trigger).
    if row.get("type") != "user" or row.get("toolUseResult") is not None:
        return False
    if row.get("isMeta"):
        from prismor.runtime.attribution import stop_hook_trigger
        return stop_hook_trigger([row]) is not None
    content = (row.get("message") or {}).get("content")
    if isinstance(content, str):
        return bool(content.strip())
    return isinstance(content, list) and any(
        isinstance(b, dict) and b.get("type") == "text" for b in content)


def _claude_reasoning(rows: List[Dict[str, Any]]) -> Iterable[str]:
    for row in _after_last(rows, _claude_turn_start):
        if row.get("type") != "assistant" or row.get("isSidechain"):
            continue
        for block in (row.get("message") or {}).get("content") or []:
            # Claude Code often keeps only the signature; an empty block is skipped.
            if isinstance(block, dict) and block.get("type") == "thinking":
                yield str(block.get("thinking") or "")


def _codex_reasoning(rows: List[Dict[str, Any]]) -> Iterable[str]:
    def start(row: Dict[str, Any]) -> bool:
        return row.get("type") == "event_msg" and (row.get("payload") or {}).get("type") == "task_started"

    for row in _after_last(rows, start):
        p = row.get("payload") or {}
        if row.get("type") == "response_item" and p.get("type") == "reasoning":
            # The readable half is the summary; encrypted_content is not.
            for part in p.get("summary") or []:
                if isinstance(part, dict):
                    yield str(part.get("text") or "")


def _copilot_events(payload: Dict[str, Any], session_id: str) -> str:
    path = payload.get("transcriptPath") or payload.get("transcript_path")
    if path:
        return str(path)
    home = Path(os.environ.get("COPILOT_HOME") or Path.home() / ".copilot")
    return str(home / "session-state" / session_id / "events.jsonl")


def _copilot_turn(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Reply, reasoning and output tokens of the last turn in a Copilot events.jsonl."""
    reply, reasoning, tokens, model = "", [], 0, ""
    for row in _after_last(rows, lambda r: r.get("type") == "user.message"):
        data = row.get("data") if isinstance(row.get("data"), dict) else {}
        if row.get("type") == "assistant.message":
            # One message per model call; the last one with text is the answer.
            if str(data.get("content") or "").strip():
                reply = str(data["content"])
            reasoning.append(str(data.get("reasoningText") or ""))
            if isinstance(data.get("outputTokens"), int):
                tokens += data["outputTokens"]
            if data.get("model"):  # 1.0.90+; older builds name it on tool rows only
                model = str(data["model"])
        elif row.get("type") == "tool.execution_complete" and data.get("model") and not model:
            model = str(data["model"])
    return {"reply": reply, "reasoning": reasoning, "output_tokens": tokens, "model": model}


def _join(parts: Iterable[str]) -> str:
    return "\n\n".join(p.strip() for p in parts if p and p.strip())


def reply_event(agent: str, payload: Dict[str, Any], session_id: str) -> Dict[str, Any]:
    """The ``assistant_response`` event for a reply hook payload."""
    name = _event_name(agent, payload)
    transcript = str(payload.get("transcript_path") or "")
    meta: Dict[str, Any] = {}
    reply, reasoning = "", ""

    if agent in ("claude", "codex"):
        reply = str(payload.get("last_assistant_message") or "")
        rows = _tail_rows(transcript) if transcript else []
        reasoning = _join(_claude_reasoning(rows) if agent == "claude" else _codex_reasoning(rows))
        # A Stop hook that exited 2 started this turn; nobody typed a prompt.
        if agent == "claude" and payload.get("stop_hook_active"):
            from prismor.runtime.attribution import stop_hook_trigger
            meta["triggered_by"] = stop_hook_trigger(rows) or {"event": "Stop", "hook": ""}
        if name == "StopFailure":
            meta["error"] = True  # the field holds the API error text, not a reply
    elif agent == "cursor":
        if name == "afterAgentThought":
            reasoning = str(payload.get("text") or "")
            if payload.get("duration_ms") is not None:
                meta["duration_ms"] = payload.get("duration_ms")
        else:
            reply = str(payload.get("text") or "")
        meta["generation_id"] = payload.get("generation_id")
    elif agent == "gemini":
        reply = str(payload.get("prompt_response") or "")
    elif agent == "windsurf":
        info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
        reply = str(info.get("response") or "")
        meta["execution_id"] = payload.get("execution_id")
    elif agent == "copilot":
        reply = str(payload.get("last_assistant_message") or "")
        turn = _copilot_turn(_tail_rows(_copilot_events(payload, session_id)))
        reply = reply or turn["reply"]
        reasoning = _join(turn["reasoning"])
        if turn["output_tokens"]:
            meta["output_tokens"] = turn["output_tokens"]
        if turn["model"]:
            meta["model"] = turn["model"]

    model = payload.get("model_id") or payload.get("model")
    if isinstance(model, str) and model:
        meta["model"] = model
    meta.update({
        "response_chars": len(reply),
        "reasoning_chars": len(reasoning),
        "truncated": len(reply) > _TEXT_LIMIT or len(reasoning) > _REASONING_LIMIT,
        "cwd": payload.get("cwd"),
        "raw": {k: v for k, v in payload.items()
                if k not in ("last_assistant_message", "prompt_response", "text", "tool_info")},
    })
    event: Dict[str, Any] = {
        "ts": payload.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "agent": agent,
        "agent_event": name,
        "type": "assistant_response",
        "response": reply[:_TEXT_LIMIT],
        "metadata": {k: v for k, v in meta.items() if v not in (None, "")},
    }
    if reasoning:
        event["reasoning"] = reasoning[:_REASONING_LIMIT]
    return event


# ── Antigravity transcript ──────────────────────────────────────────────────
# Antigravity hooks carry no prompt, reply or tool output, and the transcript
# row for a call is written only after its PostToolUse hook returns
# (google-antigravity/antigravity-cli#1138; seen live on agy 1.5.17), so it is
# all read back by the next PreToolUse, PostInvocation or Stop. Rows already
# taken are remembered per session by digest, not by a step_index high-water
# mark: a rewound conversation reuses step numbers.
#
# A result's ``step_index`` is the ``stepIdx`` its PreToolUse payload carried,
# and a background command's ``task-N`` is the step of the call that started
# it: ``antigravity_outcome`` reads both, ``pair_antigravity`` joins them.
# ponytail: same tail window as above.

#: Prompt and reply rows recorded by one hook. Results are never held back (the
#: next call is judged with them); a long session's first hook after an upgrade
#: would otherwise evaluate hundreds of rows inside its own time limit.
_AG_TRACE_BATCH = 25
_AG_REQUEST = re.compile(r"\s*<USER_REQUEST>\n?(.*?)\n?</USER_REQUEST>", re.S)
_AG_TASK = re.compile(r"/task-(\d+)\" finished with result:")
_AG_EXIT = re.compile(r"^Command exited with code (-?\d+)\.\n\nCommand output:\n?", re.M)
_AG_DONE = re.compile(r"^Completed At: (\S+)$", re.M)
_AG_STAMPS = re.compile(r"\A(?:(?:Created|Completed) At: \S+\n)+")


def _ag_ts(row: Dict[str, Any]) -> str:
    """``created_at`` in the form hook events use. The trail sorts these as
    text, and ``...56Z`` sorts after ``...56.18+00:00``."""
    ts = str(row.get("created_at") or "")
    return ts[:-1] + "+00:00" if ts.endswith("Z") else ts or datetime.now(timezone.utc).isoformat()


def antigravity_outcome(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """What a stored Antigravity ``tool_result`` says about its call: ``step``
    (the call's ``stepIdx``), ``at`` (epoch by which it had run), ``output``, ``exit_code`` (None when the text
    gives none) and ``failed``. None for any other event. Read from the stored
    text, so sessions recorded before this existed are paired as well.

    ``exit_code`` only means something for a shell call: the caller knows which
    call this was, and a file that was read can hold the same words."""
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    if (event.get("agent") != "antigravity" or event.get("agent_event") != "PostToolUse"
            or meta.get("step_index") is None):
        return None
    text = str(event.get("response") or "")
    task = _AG_TASK.search(text[:2000]) if "<SYSTEM_MESSAGE>" in text[:400] else None
    code = _AG_EXIT.search(text[:2000])
    done = _AG_DONE.search(text[:300])
    from prismor.runtime.store import _epoch_of
    return {
        "at": _epoch_of(done.group(1)) if done else _epoch_of(event.get("ts")),
        "step": int(task.group(1)) if task else meta["step_index"],
        "output": text[code.end():] if code else _AG_STAMPS.sub("", text),
        "exit_code": int(code.group(1)) if code else meta.get("exit_code"),
        "failed": meta.get("status") == "ERROR",
    }


def pair_antigravity(calls: List[tuple], results: List[tuple]) -> Dict[int, int]:
    """{index in ``results``: index in ``calls``}; each item is ``(epoch, step)``.

    A rewound conversation reuses step numbers, so a result belongs to the
    latest call of its step made before it finished. A result with no finish
    time is stamped when agy starts the step, up to a minute before our hook
    runs when the model sends calls in a batch; it falls to the first call."""
    out: Dict[int, int] = {}
    by_step: Dict[Any, List[tuple]] = {}
    for i, (at, step) in enumerate(calls):
        if step is not None:
            by_step.setdefault(step, []).append((at or 0.0, i))
    for i, (at, step) in enumerate(results):
        same = by_step.get(step)
        if same:  # + 1: the finish time is in whole seconds
            out[i] = max([c for c in same if c[0] <= (at or 0.0) + 1] or [min(same)])[1]
    return out


def antigravity_events(payload: Dict[str, Any], session_id: str) -> List[Dict[str, Any]]:
    """Events for the transcript rows not yet recorded, oldest first: what the
    person asked (``prompt``), what the model said and thought
    (``assistant_response``) and what each call returned (``tool_result``).
    The caller marks them with ``mark_seen`` (``metadata.row``)."""
    transcript = str(payload.get("transcriptPath") or "")
    if not (transcript and session_id):
        return []
    seen = _seen(session_id)
    roots = payload.get("workspacePaths") or [None]
    root = str(payload.get("rootConversationId") or "")
    child = bool(root) and root != str(payload.get("conversationId") or "")
    out = []
    traced = 0
    for row in _tail_rows(transcript):
        text = str(row.get("content") or "")
        kind = row.get("type")
        thinking = str(row.get("thinking") or "")
        event: Dict[str, Any]
        meta: Dict[str, Any] = {}
        if kind == "USER_INPUT" and row.get("source") == "USER_EXPLICIT":
            asked = _AG_REQUEST.match(text)
            said = (asked.group(1) if asked else text).strip()
            if not said:
                continue
            # agy wraps the request in its own metadata; only the request was typed.
            event = {"agent_event": "UserPromptSubmit", "type": "prompt", "prompt": said}
            # A subagent's "user" is the agent that started it.
            meta = {"origin": "session" if child else "user", "raw": {"prompt": said}}
        elif kind == "PLANNER_RESPONSE" and (text.strip() or thinking.strip()):
            event = {"agent_event": "PostInvocation", "type": "assistant_response", "response": text[:_TEXT_LIMIT]}
            if thinking.strip():
                event["reasoning"] = thinking[:_REASONING_LIMIT]
            meta = {"model": row.get("model"), "output_tokens": row.get("output_tokens"),
                    "response_chars": len(text), "reasoning_chars": len(thinking),
                    "truncated": len(text) > _TEXT_LIMIT or len(thinking) > _REASONING_LIMIT or None}
        # GENERIC is a tool result; a background command's output arrives later
        # as a system message. A call a hook denied ran nothing, and its "output"
        # is the block reason, which reads like the attack it describes. Other
        # system messages (a subagent reporting back) are nobody's prompt.
        elif kind == "GENERIC" or (kind == "SYSTEM_MESSAGE" and "finished with result:" in text):
            if not text.strip() or str(row.get("error") or "").startswith("tool call denied by pre-tool hook"):
                continue
            event = {"agent_event": "PostToolUse", "type": "tool_result", "response": text[:_TEXT_LIMIT]}
            meta = {"exit_code": row.get("exit_code")}
        else:
            continue
        # Results keep the digest they had before prompts and replies were
        # read, so an upgrade does not record them twice.
        d = _digest(f"{row.get('step_index')}|{row.get('created_at')}|{text or thinking}")
        if d in seen:
            continue
        if event["type"] != "tool_result":
            if traced >= _AG_TRACE_BATCH:
                continue  # the next hook takes it
            traced += 1
        seen.add(d)
        out.append({
            "ts": _ag_ts(row),
            "session_id": session_id,
            "agent": "antigravity",
            **event,
            "metadata": {"row": d, "step_index": row.get("step_index"), "status": row.get("status"),
                         "cwd": roots[0], "transcript_path": transcript,
                         **{k: v for k, v in meta.items() if v not in (None, "")}},
        })
    return out


# ── Background-task notifications ───────────────────────────────────────────
# A finished background agent, shell or Monitor reaches the model as a
# ``<task-notification>`` user turn. The Claude CLI sends it through
# UserPromptSubmit, but the desktop app queues it straight into the
# transcript and no hook fires, so it is read back from the transcript at the
# next Stop. Each one is recorded once: the hash of its text is kept per
# session, and a notification that did come through UserPromptSubmit is
# marked there so the Stop scan skips it.
# ponytail: tail window, so a notification more than _TAIL_BYTES before a
# Stop is missed; a read offset per session lifts that.

_NOTICE_TAG = "<task-notification"


def _row_text(row: Dict[str, Any]) -> str:
    content = (row.get("message") or {}).get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("text") or "") for b in content
                         if isinstance(b, dict) and b.get("type") == "text")
    return ""


def _seen_path(session_id: str) -> Path:
    from prismor.runtime.subagents import _ledger
    return _ledger(session_id).with_suffix(".notified")


def _seen(session_id: str) -> set:
    try:
        return set(_seen_path(session_id).read_text(encoding="utf-8").split())
    except OSError:
        return set()


def _digest(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()[:24]


def mark_seen(session_id: str, digests: Iterable[str]) -> None:
    digests = list(digests)
    if not digests:
        return
    try:
        path = _seen_path(session_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write("".join(d + "\n" for d in digests))
    except OSError:
        pass


def mark_notification(session_id: str, prompt: str) -> None:
    """A notification that arrived through UserPromptSubmit is already recorded."""
    if session_id and str(prompt or "").lstrip().startswith(_NOTICE_TAG):
        mark_seen(session_id, [_digest(prompt)])


def pending_notifications(payload: Dict[str, Any], session_id: str) -> List[Dict[str, Any]]:
    """UserPromptSubmit-shaped payloads for the notifications in the transcript
    that no hook has recorded yet, oldest first. Marks them as recorded."""
    transcript = str(payload.get("transcript_path") or "")
    if not (transcript and session_id):
        return []
    seen = _seen(session_id)
    out, fresh = [], []
    for row in _tail_rows(transcript):
        if row.get("isSidechain"):
            continue
        # Delivered between turns it is a user row; queued while a turn was
        # running it is a queued_command attachment carrying the same text.
        att = row.get("attachment") if isinstance(row.get("attachment"), dict) else {}
        if row.get("type") == "user":
            text = _row_text(row)
        elif row.get("type") == "attachment" and att.get("type") == "queued_command":
            text = str(att.get("prompt") or "")
        else:
            continue
        if not text.lstrip().startswith(_NOTICE_TAG):
            continue
        d = _digest(text)
        if d in seen:
            continue
        seen.add(d)
        fresh.append(d)
        out.append({"hook_event_name": "UserPromptSubmit", "session_id": payload.get("session_id"),
                    "prompt": text, "timestamp": row.get("timestamp"), "cwd": payload.get("cwd"),
                    "transcript_path": transcript, "delivered_by": "transcript",
                    # tokens, tool uses and duration of the task, when the app sends them
                    "task_usage": att.get("usage")})
    mark_seen(session_id, fresh)
    return out
