"""Developer views over the session store: what went wrong, who wrote this,
where agents keep tripping, what a session changed.

The store already holds every tool call. What it lacks for Claude is the
outcome: a failed call fires ``PostToolUseFailure``, not ``PostToolUse``, so a
failed command is a PreToolUse row with no result. The session transcript
(``transcript_path`` on every hook payload) records each result with
``is_error`` and tags hook denials with ``toolDenialKind``, so for Claude the
transcript is the source and the events table is the fallback for every other
agent (calls known, outcome not).

Everything returned here passes through the same redaction ``prismor query``
applies: these views print commands, errors and prompts.
"""

from __future__ import annotations

import bisect
import difflib
import fnmatch
import itertools
import html
import json
import os
import re
import sqlite3
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from prismor.runtime.store import _connect_ro, locked_json_update, prismor_home

LOOP_MIN = 3        # same failing call this many times is a loop
CHURN_MIN = 5       # one file written this many times in a session
DIFF_MAX = 400      # diff lines kept per file
_WRITE_TOOLS = {"Edit", "MultiEdit", "Write", "NotebookEdit", "apply_patch"}


def _is_write(c: Dict[str, Any]) -> bool:
    """Claude's write tools, or any agent's call the hook typed `file_write`
    (Antigravity `edit_file`, qwen `write_file`, proxy `str_replace_editor`...)."""
    return c["tool"] in _WRITE_TOOLS or c.get("type") == "file_write"


def _is_shell(c: Dict[str, Any]) -> bool:
    """Claude's Bash, or any agent's call the hook typed `shell`."""
    return c["tool"] == "Bash" or c.get("type") == "shell"


_PATCH_HEAD = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$")
_DELETED = "@@ deleted"  # a diff that removed the file; its old text was never recorded


def _patch_sections(patch: str) -> Dict[str, List[str]]:
    """{path: diff lines} for each file of a Codex `*** Begin Patch` block."""
    out: Dict[str, List[str]] = {}
    cur: Optional[List[str]] = None
    for l in str(patch).splitlines():
        m = _PATCH_HEAD.match(l)
        if m:
            cur = out.setdefault(m.group(2), [])
            if m.group(1) == "Delete":
                cur.append(_DELETED + " by the patch")
        elif l.startswith("*** ") or cur is None:
            continue  # Begin/End/Move markers, text before the first file
        elif l.startswith("@@"):
            cur.append("@@")
        elif l[:1] in "+- ":
            cur.append(l)
    return out


def _patch_of(call: Dict[str, Any]) -> str:
    inp = call.get("input") or {}
    return next((v for v in (inp.get("command"), inp.get("patch"), inp.get("input"))
                 if isinstance(v, str) and "*** Begin Patch" in v), "")


def _abs_path(p: str, cwd: Optional[str]) -> str:
    """A patch (Codex apply_patch) names files relative to the agent's cwd, which
    the event records; without it, `src/x.py` in two repos reads as one file."""
    if not p or not cwd or p.startswith("~") or os.path.isabs(p):
        return p
    return os.path.normpath(os.path.join(cwd, p))


def _same_file(a: str, b: str) -> bool:
    """A patch names files relative to the cwd; the event may hold either form."""
    return a == b or a.endswith("/" + b.lstrip("./")) or b.endswith("/" + a.lstrip("./"))


# A policy said no (a hook, the harness, the user), as opposed to the call failing.
# A failure the exit code hid: agents pipe through `| tail`, so the shell reports
# tail's 0 while the tests inside failed. Only unambiguous runner summaries count.
_OUTPUT_FAIL = re.compile(
    r"^(?:=+ .*\b\d+ (?:failed|errors?)\b.*=+$|ERROR collecting .*|E?\s*ImportError while importing .*"
    r"|FAILED \S+.*|Tests?:\s+\d+ failed.*|npm (?:ERR!|error) .*|.*error TS\d+:.*|error(?:\[E\d+\])?: .*"
    r"|--- FAIL: .*|FAIL\s+\S+.*|.*: command not found|Traceback \(most recent call last\):)$", re.M)
# pytest puts the cause of a failure or collection error on an `E   ...Error:` line.
_PYTEST_CAUSE = re.compile(r"^E\s+(\w+(?:Error|Exception)\b.*)$", re.M)
_DENIAL = re.compile(r"(Error: )?(Blocked|\S+ hook error|Permission to use|The user doesn't want|"
                     r"Permission for this action (?:was|has been) denied|The server-side auto mode classifier|"
                     r"Prismor|Hook PreToolUse)", re.I)

# Prismor names itself at the start of what it says, after the prefix Claude puts
# on any hook's refusal. Anchored: another hook's message can quote a path with
# "Prismor" in it.
_HOOK_SAID = re.compile(r"(?:Error: )?(\w+:\S+ hook error: )?(?:\[.*?\]: )?\s*(Prismor\b)?", re.S)
_BY_KIND = {"user-rejected": "user", "automode-blocked": "auto", "automode-unavailable": "auto"}
_BY_TEXT = (("The user doesn't want", "user"), ("The server-side auto mode classifier", "auto"),
            ("Permission for this action", "auto"))


#: How Claude Code records a prompt a hook refused; the prompt itself is dropped.
_PROMPT_REFUSED = "UserPromptSubmit operation blocked by hook:"


def _stopped_by(text: str, kind: str = "") -> str:
    """Who refused a call: ``prismor`` (a rule or guard), ``timeout`` (Prismor's
    hook ran out of time), ``auto`` (auto mode), ``user`` or ``other`` (another
    hook, a permission rule, a cancelled call, or not known)."""
    text = re.sub(r"</?tool_use_error>", "", text or "").strip()
    said = _HOOK_SAID.match(text)
    if said and said.group(2):
        return "timeout" if text.startswith("Prismor hook failed (TimeoutError", said.start(2)) else "prismor"
    if said and said.group(1):
        return "other"
    return _BY_KIND.get(kind) or next((by for start, by in _BY_TEXT if text.startswith(start)), "other")


_READERS = frozenset("cat head tail grep egrep rg sed awk less more wc ls find jq cut sort uniq tr nl "
                     "stat echo printf cd true".split())


def _only_reads(cmd: str) -> bool:
    """`tail -6 old.log`: a failure line it prints is the log's, not this call's."""
    # ponytail: a failure seen only by reading a background task's output file is
    # now missed, and a `$(...)` still reads as a run. Parse the shell if it matters.
    bare = re.sub(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", "_", cmd)  # a `|` inside quotes is not a pipe
    for step in re.split(r"&&|\|\||;|\||\n", bare):
        words = [w for w in step.split() if not re.fullmatch(r"\w+=\S*", w)]
        if not words or words[0] in _READERS:
            continue
        if words[0] != "git" or words[1:2] not in (["log"], ["show"], ["diff"], ["grep"]):
            return False
    return True


def _db() -> Optional[sqlite3.Connection]:
    return _connect_ro(prismor_home() / "prismor.db")


def resolve_session_id(session_id: str) -> str:
    """The full stored id for ``session_id`` or a unique prefix of one.
    Raises SystemExit naming the problem when there is no match or several,
    so a typo can't read as "Nothing went wrong" (rca on an empty record)."""
    conn = _db()
    if conn is None:
        raise SystemExit(f"Session not found: {session_id} (no session store yet)")
    try:
        if conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone():
            return session_id
        pat = session_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        hits = [r[0] for r in conn.execute(
            "SELECT session_id FROM sessions WHERE session_id LIKE ? ESCAPE '\\' LIMIT 6", (pat,))]
    finally:
        conn.close()
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise SystemExit(f"Session not found: {session_id}  (list them with: prismor sessions)")
    raise SystemExit(f"Session id {session_id!r} is ambiguous; it matches: " + ", ".join(hits[:5]))


def _redact(obj: Any) -> Any:
    from prismor.runtime.query import _redactor
    redact = _redactor(None)

    def walk(x: Any) -> Any:
        # Whole first: a pattern may need the key beside the value to match.
        try:
            return json.loads(redact(json.dumps(x, default=str)))
        except ValueError:
            pass
        # A match ran across a quote or a bare number and broke the JSON. Go
        # smaller; a value that still breaks it is hidden, never shown as it was.
        if isinstance(x, dict) and len(x) > 1:
            return {k: v for key, val in x.items() for k, v in walk({key: val}).items()}
        if isinstance(x, dict):
            return {str(k): walk(v) if isinstance(v, (dict, list)) else masked(v) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v) for v in x]
        return masked(x)

    def masked(v: Any) -> str:
        clean = redact(str(v))
        return clean if clean != str(v) else "[redacted]"

    return walk(obj)


def _detail(tool: str, inp: Dict[str, Any]) -> str:
    text = (inp.get("command") or inp.get("file_path") or inp.get("notebook_path") or inp.get("path")
            or inp.get("url") or inp.get("query") or inp.get("pattern") or inp.get("description")
            or (json.dumps(inp)[:200] if inp else ""))
    return " ".join(str(text).split())[:400]


def _error_line(text: str, limit: int = 300) -> str:
    """The line that names the cause: "Exit code 1" or a runner's banner alone says nothing."""
    text = re.sub(r"</?tool_use_error>", "", text or "")
    if "Traceback (most recent call last)" in text:  # the cause is the last line
        tail = [l.strip() for l in text.splitlines() if l.strip()]
        return tail[-1][:limit] if tail else ""
    cause = _PYTEST_CAUSE.search(text) or _OUTPUT_FAIL.search(text)
    if cause:
        return (cause.group(1) if cause.re is _PYTEST_CAUSE else cause.group(0)).strip()[:limit]
    for line in text.splitlines():
        line = line.strip()
        if line and not re.fullmatch(r"(Error: )?Exit code \d+|=+.*=+", line):
            return line[:limit]
    return text.strip()[:limit]


def _transcript_path(conn: sqlite3.Connection, session_id: str) -> str:
    row = conn.execute(
        "SELECT json_extract(raw_json, '$.metadata.raw.transcript_path') FROM events "
        "WHERE session_id = ? AND json_valid(raw_json) "
        "AND json_extract(raw_json, '$.metadata.raw.transcript_path') IS NOT NULL LIMIT 1",
        (session_id,),
    ).fetchone()
    return str(row[0]) if row and row[0] else ""


def _from_transcript(path: str, skip: frozenset = frozenset()) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Calls and prompts in a transcript; rows whose uuid is in ``skip`` (history
    copied from the session this one continues) are not this session's work."""
    calls: Dict[str, Dict[str, Any]] = {}
    prompts: List[Dict[str, str]] = []
    refused: List[Dict[str, str]] = []  # prompts Prismor stopped
    branch = cwd = ""
    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return [], {}
    with fh:
        for line in fh:
            if '"tool_use"' not in line and '"tool_result"' not in line and '"user"' not in line \
                    and _PROMPT_REFUSED not in line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            msg = rec.get("message") if isinstance(rec, dict) else None
            if isinstance(rec, dict) and rec.get("type") == "system" and rec.get("uuid") not in skip \
                    and str(rec.get("content") or "").startswith(_PROMPT_REFUSED):
                said = str(rec["content"])[len(_PROMPT_REFUSED):].strip()
                by = _stopped_by(said)
                if by in ("prismor", "timeout"):
                    refused.append({"ts": rec.get("timestamp") or "", "error": said, "by": by})
                continue
            # api-request-blob / api-request-shape rows replay earlier messages
            # to the API; only user/assistant rows are what happened.
            if not isinstance(msg, dict) or rec.get("type") not in ("user", "assistant") or rec.get("uuid") in skip:
                continue
            branch = branch or rec.get("gitBranch") or ""
            cwd = cwd or rec.get("cwd") or ""
            content = msg.get("content")
            ts = rec.get("timestamp") or ""
            if rec.get("type") == "user" and isinstance(content, str) and not rec.get("isMeta"):
                if not content.startswith("<"):  # command echoes, task notifications
                    prompts.append({"ts": ts, "text": content[:2000]})
                continue
            if not isinstance(content, list):
                continue
            for item in content:
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "tool_use":
                    inp = item.get("input") if isinstance(item.get("input"), dict) else {}
                    tool = str(item.get("name") or "")
                    calls[str(item.get("id"))] = {"id": str(item.get("id")), "ts": ts, "tool": tool,
                                                   "detail": _detail(tool, inp), "input": inp,
                                                   "error": "", "denied": False}
                elif item.get("type") == "tool_result" and str(item.get("tool_use_id")) in calls:
                    call = calls[str(item.get("tool_use_id"))]
                    body = item.get("content")
                    if isinstance(body, list):
                        body = "\n".join(str(b.get("text") or "") for b in body if isinstance(b, dict))
                    body = str(body or "")
                    call["done"] = True
                    if call["tool"] in _WRITE_TOOLS:  # keeps its patch; a Read's result is a whole file
                        call["result"] = rec.get("toolUseResult")
                    if item.get("is_error") in (True, "True", "true"):
                        call["error"] = body or "error"
                        call["denied"] = bool(rec.get("toolDenialKind")) or bool(_DENIAL.match(_error_line(body)))
                        if call["denied"]:
                            call["by"] = _stopped_by(body, str(rec.get("toolDenialKind") or ""))
                    elif call["tool"] == "Bash" and not _only_reads(str(call["input"].get("command") or "")):
                        hit = _OUTPUT_FAIL.search(body)
                        if hit:
                            # The summary line names the cause, except for a traceback, whose cause is last.
                            call["error"] = body[hit.start():]
    return list(calls.values()), {"branch": branch, "prompts": prompts, "cwd": cwd, "refusedPrompts": refused}


def _call_id(meta: Dict[str, Any]) -> str:
    raw = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
    return str(meta.get("callId") or raw.get("callId") or raw.get("tool_use_id") or "")


_AG_CHILD = re.compile(r'"conversationId":\s*"([0-9a-f-]{8,64})"')


def antigravity_input(hook: Any) -> Optional[Dict[str, Any]]:
    """An Antigravity hook payload's arguments under Claude's names, which is
    what the diffs and command lists here read. None for any other payload."""
    call = hook.get("toolCall") if isinstance(hook, dict) else None
    args = call.get("args") if isinstance(call, dict) else None
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return None
    if not isinstance(args, dict):
        return None
    out = dict(args)
    if args.get("CommandLine"):
        out["command"] = args["CommandLine"]
    chunks = args.get("Edits") or args.get("ReplacementChunks")
    if not isinstance(chunks, list):
        chunks = [args] if "Replacement" in args or "ReplacementContent" in args else []
    content = args.get("Content", args.get("CodeContent"))
    if chunks:
        out["edits"] = [{"old_string": c.get("Target") or c.get("TargetContent") or "",
                         "new_string": c.get("Replacement") or c.get("ReplacementContent") or ""}
                        for c in chunks if isinstance(c, dict)]
    elif content is not None:
        out["content"] = content
    return out


def _from_events(conn: sqlite3.Connection, session_id: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    calls, prompts, results, refused = [], [], {}, []
    by_key: Dict[Any, Dict[str, Any]] = {}
    links: Dict[str, Any] = {}
    ag_calls: List[Tuple[Any, Any]] = []  # (epoch, step) per call; Antigravity has no call id
    ag_results: List[Dict[str, Any]] = []
    # A session with no transcript (an SDK or a replayed hook) still has its
    # blocks: the findings a call raised, keyed by its position in the whole
    # session. Reading only the events said "0 denied" for a blocked session.
    from prismor.runtime.replies import antigravity_outcome, pair_antigravity
    from prismor.runtime.store import _DUPLICATE_WINDOW_S, _enforced, _epoch_of
    blocked: Dict[int, str] = {}
    for idx, title, enr in conn.execute(
            "SELECT event_index, title, enrichment_json FROM findings WHERE session_id = ?", (session_id,)):
        try:
            if _enforced(json.loads(enr or "{}")):
                blocked.setdefault(int(idx), str(title or "blocked by policy"))
        except (TypeError, ValueError):
            continue
    for rn, (ts, typ, cmd, path, url, raw, agent_event) in enumerate(conn.execute(
        "SELECT ts, type, command_text, path_text, url_text, raw_json, agent_event FROM events "
        "WHERE session_id = ? ORDER BY id",
        (session_id,),
    )):
        if agent_event not in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            continue
        try:
            event = json.loads(raw or "{}")
        except ValueError:
            event = {}
        meta = event.get("metadata") or {}
        if agent_event == "PostToolUse":
            outcome = antigravity_outcome(event)
            if outcome:
                ag_results.append(outcome)
                continue
            # Agents whose post hook carries the output (OpenCode's plugin)
            # report outcomes too; pair it with its call by id.
            _raw = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
            out = _raw.get("result") if _raw.get("result") is not None else _raw.get("tool_response")
            if _call_id(meta) and out is not None:
                results[_call_id(meta)] = out if isinstance(out, str) else json.dumps(out)
            continue
        if typ == "prompt":
            prompts.append({"ts": ts, "text": str((meta.get("raw") or {}).get("prompt") or "")[:2000]})
            if rn in blocked:
                refused.append({"ts": ts, "error": blocked[rn], "by": "prismor"})
            continue
        hook = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
        inp = hook.get("tool_input") or antigravity_input(hook) or {}
        tool = str(meta.get("tool_name") or typ)
        # A hook installed at two scopes logs each call twice.
        key = _call_id(meta) or ((hook["stepIdx"], cmd, path, url) if hook.get("stepIdx") is not None else None)
        twin = by_key.get(key) if key else None
        if twin and (_call_id(meta) or (_epoch_of(ts) or 0) - (_epoch_of(twin["ts"]) or 0) <= _DUPLICATE_WINDOW_S):
            if rn in blocked and not twin["denied"]:
                twin.update(error=blocked[rn], denied=True, by="prismor")
            continue
        ag_calls.append((_epoch_of(ts), hook.get("stepIdx")))
        root = str(hook.get("rootConversationId") or "")  # the conversation that started this one
        if root and root != session_id:
            links["spawned_from"] = {"session": root, "title": ""}
        calls.append({"id": _call_id(meta), "ts": ts, "tool": tool, "type": typ, "input": inp if isinstance(inp, dict) else {},
                      "detail": " ".join(str(cmd or path or url or "").split())[:400],
                      "error": blocked.get(rn, ""), "denied": rn in blocked,
                      **({"by": "prismor"} if rn in blocked else {})})
        if key:
            by_key[key] = calls[-1]
    for call in calls:
        body = results.get(call["id"]) if call["id"] else None
        if body is None:
            continue
        call["result"] = body
        ran = call["type"] == "shell" and not call["denied"] \
            and not _only_reads(str(call["input"].get("command") or call["detail"]))
        hit = _OUTPUT_FAIL.search(body) if ran else None
        if hit:
            call["error"] = body[hit.start():]
    pairs = pair_antigravity(ag_calls, [(o["at"], o["step"]) for o in ag_results])
    for i, n in pairs.items():  # oldest first: a background command's finish replaces its start
        call, o = calls[n], ag_results[i]
        if call["denied"]:
            continue
        shell = call["type"] == "shell"
        hit = _OUTPUT_FAIL.search(o["output"]) if shell and not _only_reads(call["detail"]) else None
        call["result"] = o["output"]
        kid = _AG_CHILD.search(o["output"]) if call["type"] == "subagent_spawn" else None
        if kid:
            links.setdefault("spawned", []).append(
                {"session": kid.group(1), "title": str(call["input"].get("Role") or "")[:200]})
        call["error"] = (o["output"] or "error" if o["failed"]
                         else f"Exit code {o['exit_code']}\n{o['output']}" if shell and o["exit_code"]
                         else o["output"][hit.start():] if hit else "")
    return calls, {"branch": "", "prompts": prompts, "refusedPrompts": refused, "outcomes": bool(results or pairs),
                   **({"lineage": links} if links else {})}


def session_calls(session_id: str, links: bool = True) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Every tool call of a session, oldest first, with its error when known.
    ``links=False`` leaves out which session started which: finding that reads every desktop app record."""
    conn = _db()
    if conn is None:
        return [], {}
    from prismor.runtime.attribution import lineage, spawn_links
    try:
        # Which session started this one, and which it started (desktop app).
        spawn = spawn_links(session_id) if links else {}
        transcript = _transcript_path(conn, session_id)
        if transcript:
            kin = lineage(transcript)
            skip = frozenset(kin.pop("inherited", ()))
            calls, meta = _from_transcript(transcript, skip)
            # Subagents write their own transcripts; without them most of a
            # fan-out session is invisible. Their prompts are not the user's.
            seen = {c["id"] for c in calls}  # a forked subagent repeats its parent's calls
            for sub in sorted(Path(transcript).with_suffix("").glob("subagents/**/*.jsonl")):
                for c in _from_transcript(str(sub), skip)[0]:
                    if c["id"] not in seen:
                        seen.add(c["id"])
                        calls.append({**c, "agent": sub.stem})
            kin.update(spawn)
            if kin:
                meta["lineage"] = kin
            if calls or meta.get("refusedPrompts") or kin.get("from"):
                calls.sort(key=lambda c: c["ts"])
                return calls, {**meta, "source": "transcript"}
        calls, meta = _from_events(conn, session_id)
        if spawn:
            meta["lineage"] = spawn
        return calls, {**meta, "source": "events"}
    finally:
        conn.close()


def default_session_id(sessions: List[Dict[str, Any]]) -> Optional[str]:
    """The session to act on when none is named: the newest live one with
    calls; failing that the newest live one, else the newest of any kind (a
    `replay:` run is a policy test and says nothing about real work)."""
    ids = [s["sessionId"] for s in sessions]
    live = [i for i in ids if not i.startswith("replay:")]
    for sid in live[:20]:
        if session_calls(sid)[0]:
            return sid
    return (live or ids or [None])[0]


def _tokens_between(session_id: str, start: str, end: str) -> int:
    conn = _db()
    if conn is None:
        return 0
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(input_tokens + output_tokens + cache_read_tokens + cache_creation_tokens), 0) "
            "FROM token_usage WHERE session_id = ? AND ts >= ? AND ts <= ?",
            (session_id, start, end),
        ).fetchone()
        return int(row[0] or 0)
    finally:
        conn.close()


def _edit_pairs(call: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(before, after) text of each change a write call made. A Write's
    previous content is not recorded, so it reads as all additions."""
    inp = call["input"]
    if isinstance(inp.get("edits"), list):
        return [(str(e.get("old_string") or ""), str(e.get("new_string") or ""))
                for e in inp["edits"] if isinstance(e, dict)]
    if "old_string" in inp or "new_string" in inp:
        return [(str(inp.get("old_string") or ""), str(inp.get("new_string") or ""))]
    if call["tool"] in ("Write", "NotebookEdit") or "content" in inp:
        return [("", str(inp.get("content") or inp.get("new_source") or ""))]
    return []


def _diff(pairs: List[Tuple[str, str]]) -> List[str]:
    """Unified-diff body lines (`+`, `-`, ` `), one `@@` line between changes."""
    out: List[str] = []
    for old, new in pairs:
        body = [l for l in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=2)
                if not l.startswith(("---", "+++"))]
        if body:
            out += body if body[0].startswith("@@") else ["@@"] + body
    return [("@@" if l.startswith("@@") else l) for l in out]


def _call_diff(call: Dict[str, Any], result: Any = None) -> List[str]:
    """Claude's own patch for the call (real line numbers, real removals) when
    the result carries one; otherwise a diff of the call's before/after text."""
    hunks = result.get("structuredPatch") if isinstance(result, dict) else None
    if hunks:
        out: List[str] = []
        for h in hunks:
            if isinstance(h, dict):
                out.append(f"@@ -{h.get('oldStart')},{h.get('oldLines')} +{h.get('newStart')},{h.get('newLines')} @@")
                out += [str(l) for l in h.get("lines") or []]
        return out
    if isinstance(result, dict) and result.get("type") == "create":
        return ["@@ new file"] + ["+" + l for l in str(result.get("content") or "").splitlines()]
    lines = _diff(_edit_pairs(call))
    if call["tool"] in ("Write", "NotebookEdit", "write_file", "write_to_file") and lines:
        # an overwrite: what it replaced was never recorded
        lines = [_OLD_UNKNOWN] + (lines[1:] if lines[0] == "@@" else lines)
    return lines


_OLD_UNKNOWN = "@@ previous content not recorded"


def _diff_stats(lines: List[str]) -> Dict[str, Any]:
    """``removedUnknown``: the diff rewrote a file whose old text was never
    recorded (a Write, a `cat > f`), so "−0" would be a guess shown as a fact."""
    return {"added": sum(l[:1] == "+" for l in lines), "removed": sum(l[:1] == "-" for l in lines),
            "removedUnknown": any(l == _OLD_UNKNOWN or l.startswith(("@@ written from the shell", _DELETED))
                                  for l in lines),
            "deleted": bool(lines) and any(l.startswith(_DELETED) for l in lines),
            "diff": lines[:DIFF_MAX], "truncated": len(lines) > DIFF_MAX}


def _removed(stats: Dict[str, Any]) -> str:
    return "~" if stats.get("removedUnknown") and not stats["removed"] else str(stats["removed"])


_Session = Tuple[List[Dict[str, Any]], Dict[str, Any]]  # what session_calls returns


def session_dev(session_id: str) -> Dict[str, Any]:
    """Both halves of the session view, from one read of the session."""
    session = session_calls(session_id)
    return {"rca": rca(session_id, session), "changes": changes(session_id, session)}


def rca(session_id: str, session: Optional[_Session] = None) -> Dict[str, Any]:
    """What went wrong in one session: first failure, loops, reverts, churn."""
    calls, meta = session or session_calls(session_id)
    failed = [c for c in calls if c["error"] and not c["denied"]]
    denied = [c for c in calls if c["denied"]]
    stops = Counter(c["by"] for c in denied)
    # The last 30 of each, so refusals by others cannot push Prismor's out.
    kept = {id(c) for by in stops for c in [d for d in denied if d["by"] == by][-30:]}

    # Per agent: three parallel subagents failing once each is not one retrying.
    by_detail: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for c in failed:
        by_detail[(c.get("agent", ""), c["tool"], c["detail"])].append(c)
    loops = []
    for (_, tool, detail), group in by_detail.items():
        if len(group) >= LOOP_MIN:
            loops.append({"tool": tool, "detail": detail, "count": len(group),
                          "first": group[0]["ts"], "last": group[-1]["ts"],
                          "error": _error_line(group[-1]["error"]),
                          "tokens": _tokens_between(session_id, group[0]["ts"], group[-1]["ts"])})
    loops.sort(key=lambda l: -l["count"])

    # A revert is an edit that puts back exactly what an earlier edit replaced.
    reverts, done = [], defaultdict(set)
    writes: Counter = Counter()
    for c in calls:
        if not _is_write(c) or c["error"]:
            continue
        path = c["detail"]
        writes[path] += 1
        for old, new in _edit_pairs(c):
            if (new, old) in done[path] and old != new:
                reverts.append({"path": path, "ts": c["ts"], "restored": new[:200]})
            done[path].add((old, new))
    churn = [{"path": p, "writes": n} for p, n in writes.most_common() if n >= CHURN_MIN]

    first = None
    if failed:
        i = calls.index(failed[0])
        first = {**_public(failed[0]), "before": [_public(c) for c in calls[max(0, i - 3):i]]}

    out = {
        "sessionId": session_id, "source": meta.get("source", ""), "outcomes": meta.get("outcomes", False),
        "branch": meta.get("branch", ""),
        "calls": len(calls), "failures": len(failed), "denied": len(denied),
        "firstFailure": first, "loops": loops, "reverts": reverts, "churn": churn,
        "failed": [_public(c) for c in failed[-30:]],
        "stops": dict(stops), "refusedPrompts": len(meta.get("refusedPrompts") or []),
        "deniedCalls": [{**_public(c), "by": c["by"]} for c in denied if id(c) in kept],
    }
    return _redact(out)


def _public(c: Dict[str, Any]) -> Dict[str, Any]:
    return {"ts": c["ts"], "tool": c["tool"], "detail": c["detail"], "error": _error_line(c["error"])}


_TEST_RUNNER = re.compile(
    r"^(?:[A-Z_][A-Z0-9_]*=\S*\s+)*(?:python3?\s+-m\s+|npx\s+|uv\s+run\s+)?"
    r"(?:pytest|jest|vitest|mocha|tox|rspec|(?:cargo|go)\s+test|(?:npm|pnpm|yarn)(?:\s+run)?\s+test|make\s+(?:test|check))(?:\s|$)")


def _runs_tests(cmd: str) -> str:
    """The step of the command that *is* a test run ("" if none), not a file or heredoc mentioning one."""
    from prismor.runtime.shell_context import heredocs
    for h in reversed(heredocs(cmd)):  # a heredoc body is data, not commands
        cmd = cmd[:h.start] + cmd[h.end:]
    return next((seg.strip() for seg in re.split(r"&&|\|\||;|\||\n", cmd) if _TEST_RUNNER.match(seg.strip())), "")


def changes(session_id: str, session: Optional[_Session] = None) -> Dict[str, Any]:
    """What a session did to the repo, plus a PR description drafted from it."""
    calls, meta = session or session_calls(session_id)
    root = (meta.get("cwd") or "").rstrip("/") + "/"
    files: Counter = Counter()
    diffs: Dict[str, List[str]] = defaultdict(list)
    for c in calls:
        if _is_write(c) and not c["error"]:
            patch = _patch_of(c)
            for path, diff in (_patch_sections(patch).items() if patch else [(c["detail"], _call_diff(c, c.get("result")))]):
                f = path[len(root):] if root != "/" and path.startswith(root) else path
                files[f] += 1
                diffs[f] += diff
        elif _is_shell(c) and not c["error"]:
            for path, diff in _shell_write_diffs(str(c["input"].get("command") or ""), meta.get("cwd")):
                f = path[len(root):] if root != "/" and path.startswith(root) else path
                files[f] += 1
                diffs[f] += diff
    commands: List[str] = []
    for c in calls:
        if _is_shell(c) and not c["error"] and c["detail"] not in commands:
            commands.append(c["detail"])
    from prismor.runtime.attribution import prompt_label
    asks = [t.splitlines()[0][:200] for t in (prompt_label(p["text"]).strip() for p in meta.get("prompts", [])) if t]
    md = ["## Summary", *([f"- {a}" for a in asks[:8]] or ["- (no prompts recorded)"]),
          "", "## Files changed",
          *([f"- `{f}` (+{_diff_stats(diffs[f])['added']} −{_removed(_diff_stats(diffs[f]))})"
             for f, _ in files.most_common()] or ["- none"])]
    tests = list(dict.fromkeys(filter(None, (_runs_tests(str(c["input"].get("command") or c["detail"]))
                                             for c in calls if _is_shell(c) and not c["error"]))))
    if tests:
        md += ["", "## Tested with", *[f"- `{t[:160]}`" for t in tests[-5:]]]
    return _redact({"sessionId": session_id, "branch": meta.get("branch", ""),
                    "prompts": asks, "files": [{"path": f, "writes": n, **_diff_stats(diffs[f])} for f, n in files.most_common()],
                    "commands": commands[-40:], "prDescription": "\n".join(md),
                    "lineage": meta.get("lineage", {})})


def _ensure_path_index() -> None:
    """Partial index for blame, built on first use rather than in the hook path:
    on a multi-GB store the one-time build takes seconds."""
    db = prismor_home() / "prismor.db"
    if not db.exists():
        return
    try:
        conn = sqlite3.connect(str(db), timeout=2)
        try:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_write_path ON events(path_text) "
                         "WHERE type = 'file_write'")
        finally:
            conn.close()
    except sqlite3.Error:
        pass  # a busy store: blame still works, just slower


# A write is on record once its PostToolUse fired. These agents' hooks log the
# pre-call event for a file write and a separate tool_result afterwards, so for
# them the pre-call row is the record.
# ponytail: a denied write by one of these still shows; no result on the row to tell them apart.
_PRE_ONLY = "('antigravity', 'prismor-proxy', 'mcp-gateway')"
_RECORDED = ("e.type = 'file_write' AND (LOWER(e.agent_event) = 'posttooluse' OR s.agent IN " + _PRE_ONLY + ")")


def blame(path: str, line: Optional[int] = None, limit: int = 20) -> Dict[str, Any]:
    """Which agent sessions wrote this file, newest first, with the prompt that asked.

    With a line number, only writes whose text contains that line's current
    text are kept, so the first row is the session that wrote it.
    """
    target = str(Path(path).expanduser().resolve())
    needle = ""
    _ensure_path_index()
    conn = _db()
    if conn is None:
        return {"path": target, "line": line, "text": needle, "writes": []}
    rows, seen = [], set()
    try:
        # The dashboard calls this over HTTP: only read a file an agent is on record writing.
        wanted = {target, path, os.path.normpath(os.path.expanduser(path))}
        # A relative path_text (a patch's) is this file only if it joins with its cwd to the target.
        rel = [(p, cwd) for p, cwd in conn.execute(
            "SELECT DISTINCT path_text, json_extract(raw_json, '$.metadata.cwd') FROM events "
            "WHERE type = 'file_write' AND path_text != '' AND substr(path_text, 1, 1) NOT IN ('/', '~') "
            "AND ? LIKE '%' || path_text", (target,))]
        rel_ok = {(p, cwd) for p, cwd in rel if _abs_path(p, cwd) in wanted or not cwd}
        known = rel_ok or conn.execute("SELECT 1 FROM events WHERE type = 'file_write' AND path_text IN (?, ?) LIMIT 1",
                                       (target, path)).fetchone()
        if line and known:
            try:
                lines = Path(target).read_text(encoding="utf-8", errors="replace").splitlines()
                needle = lines[line - 1].strip() if 0 < line <= len(lines) else ""
            except OSError:
                needle = ""
        rel_paths = sorted({p for p, _ in rel_ok})
        for eid, sid, ts, raw, agent, ptext in conn.execute(
            "SELECT e.id, e.session_id, e.ts, e.raw_json, s.agent, e.path_text FROM events e "  # nosec B608 - _RECORDED is a module constant; values are bound
            "LEFT JOIN sessions s USING(session_id) WHERE " + _RECORDED +
            " AND (e.path_text IN (" + ",".join("?" * (2 + len(rel_paths))) + ") "
            "OR (e.raw_json LIKE '%patch_paths%' AND e.raw_json LIKE ?)) "
            "ORDER BY e.id DESC LIMIT 500",
            (target, path, *rel_paths, "%" + Path(path).name + "%"),
        ):
            try:
                meta = json.loads(raw or "{}").get("metadata") or {}
            except ValueError:
                meta = {}
            hook = meta.get("raw") or {}
            cwd = meta.get("cwd")
            # the same relative name in another repo is another file
            if cwd and ptext and ptext not in (target, path) and _abs_path(ptext, cwd) not in wanted \
                    and "patch_paths" not in meta:
                continue
            inp = hook.get("tool_input") or {}
            call = hook.get("tool_use_id") or ts
            patch = _patch_of({"input": inp})
            section = None
            if patch:  # a multi-file patch: this file's part of it, or not our row at all
                mine = lambda p: (_abs_path(p, cwd) in wanted if cwd and not os.path.isabs(p)
                                  else _same_file(p, target) or _same_file(p, path))
                section = next((d for p, d in _patch_sections(patch).items() if mine(p)), None)
                if section is None:
                    continue
            text = "\n".join(str(v) for v in (inp.get("new_string"), inp.get("content"), *(section or []),
                                              *[e.get("new_string") for e in inp.get("edits") or [] if isinstance(e, dict)])
                             if v)
            if (needle and len(needle) >= 4 and needle not in text) or call in seen:
                continue  # one call is logged twice when the hook is installed at two scopes
            seen.add(call)
            rows.append({"ts": ts, "sessionId": sid, "agent": agent or "",
                         "prompt": _asked(conn, sid, eid),
                         **_diff_stats(section if section is not None else
                                       _call_diff({"tool": str(hook.get("tool_name") or ""), "input": inp},
                                                  hook.get("tool_response")))})
            if len(rows) >= limit:
                break
        for w in _shell_writes():
            if not (w["path"] == target or (w["deleted"] and _removes(w["path"], target))) or (needle and len(needle) >= 4 and needle not in "\n".join(w["diff"])):
                continue
            agent = conn.execute("SELECT agent FROM sessions WHERE session_id = ?", (w["sessionId"],)).fetchone()
            rows.append({"ts": w["ts"], "sessionId": w["sessionId"], "agent": (agent or [""])[0] or "", "via": "shell",
                         "prompt": _asked(conn, w["sessionId"], w["id"]), **_diff_stats(w["diff"])})
    finally:
        conn.close()
    rows.sort(key=lambda r: r["ts"] or "", reverse=True)
    return _redact({"path": target, "line": line, "text": needle, "writes": rows[:limit]})


def _shell_write_diffs(cmd: str, cwd: Optional[str]) -> List[Tuple[str, List[str]]]:
    """(path, diff) for each file a shell command writes. A heredoc's body is
    the new text; the old text was never recorded, so it reads as a rewrite."""
    from prismor.runtime.provenance import shell_paths
    from prismor.runtime.shell_context import heredocs
    from prismor.runtime.provenance import shell_scan
    base = Path(cwd) if cwd else None
    try:
        scan = shell_scan(cmd, base)
        written, gone = scan.writes, scan.deleted
        docs = heredocs(cmd)
    except Exception:
        return []
    out: Dict[str, List[str]] = {}
    for h in docs:  # each heredoc feeds the file its own opener line redirects to
        opener = cmd[cmd.rfind("\n", 0, h.start) + 1:h.op_end] + cmd[h.op_end:cmd.find("\n", h.op_end)]
        for p in shell_paths(opener, base)[1] & written:
            out[p] = [f"@@ written from the shell: $ {' '.join(opener.split())[:200]}"] + \
                ["+" + l for l in cmd[h.body_start:h.body_end].splitlines()]
    for p in written - set(out):
        out[p] = [f"@@ written from the shell: $ {' '.join(cmd.split())[:200]}"]
    for p in gone:  # `cat > f && rm f`: the file ends up gone
        out[p] = [f"{_DELETED} from the shell: $ {' '.join(cmd.split())[:200]}"]
    return [(p, d) for p, d in out.items() if "$" not in p]


_GLOB = re.compile(r"[*?\[]")


def _removes(gone: str, path: str) -> bool:
    """Whether deleting ``gone`` (a file, a directory, a glob as typed) removed ``path``."""
    if gone == path or path.startswith(gone.rstrip("/") + "/"):
        return True
    return bool(_GLOB.search(gone)) and os.path.dirname(gone) == os.path.dirname(path) \
        and fnmatch.fnmatchcase(os.path.basename(path), os.path.basename(gone))


SHELL_SCAN = 3000    # recent shell commands checked for file writes
_SHELL_CACHE: Dict[str, Any] = {}
_SHELL_LOCK = threading.Lock()  # one parse at a time; a second caller waits and reuses it


def _shell_writes() -> List[Dict[str, Any]]:
    with _SHELL_LOCK:
        return _scan_shell_writes()


def _scan_shell_writes() -> List[Dict[str, Any]]:
    """Files written from the shell (`cat > f <<EOF`, `>>`, `tee`) or removed
    (`rm`, `git rm`, `mv`): agents do this often and it never becomes a
    file_write event. Parsed with the same
    scanner provenance uses, cached until the store gets a new event.

    ponytail: only the last SHELL_SCAN redirecting commands; a hook-time index if older history matters.
    """
    conn = _db()
    if conn is None:
        return []
    try:
        top = conn.execute("SELECT MAX(id) FROM events").fetchone()[0]
        if _SHELL_CACHE.get("top") == top and _SHELL_CACHE.get("db") == str(prismor_home()):
            return _SHELL_CACHE["rows"]
        rows = conn.execute(
            "SELECT id, session_id, ts, command_text, json_extract(raw_json, '$.metadata.cwd') FROM events "
            "WHERE type = 'shell' AND agent_event = 'PostToolUse' "
            "AND (command_text LIKE '%>%' OR command_text LIKE '%tee %' OR command_text LIKE '%rm %' "
            "OR command_text LIKE '%unlink %' OR command_text LIKE '%shred %' OR command_text LIKE '%mv %') "
            "ORDER BY id DESC LIMIT ?",
            (SHELL_SCAN,),
        ).fetchall()
    finally:
        conn.close()
    # Parsing is the slow part (~2 ms a command), and a live agent adds an
    # event every few seconds: keep each command's parse by event id so a
    # refresh parses only what is new.
    parsed = _SHELL_CACHE.get("parsed") if _SHELL_CACHE.get("db") == str(prismor_home()) else None
    parsed = parsed if parsed is not None else {}
    out, keep = [], {}
    for eid, sid, ts, cmd, cwd in rows:
        if eid not in parsed:
            parsed[eid] = _shell_write_diffs(cmd or "", cwd)
        keep[eid] = parsed[eid]
        for path, diff in keep[eid]:
            out.append({"id": eid, "sessionId": sid, "ts": ts, "path": path, "diff": diff,
                        "deleted": diff[0].startswith(_DELETED)})
    _SHELL_CACHE.update(top=top, db=str(prismor_home()), rows=out, parsed=keep)
    return out


def _written_under(gone: set) -> set:
    """Recorded writes inside deleted folders, whenever they happened: a file written
    before the window still lists as deleted when its folder goes inside it.
    ponytail: absolute paths only; a relative one needs its cwd from the raw event."""
    heads = {(os.path.dirname(g) if _GLOB.search(g) else g.rstrip("/")) + "/" for g in gone}
    conn = _db()
    if conn is None:
        return set()
    try:
        return {r[0] for h in heads for r in conn.execute(
            "SELECT DISTINCT e.path_text FROM events e LEFT JOIN sessions s USING(session_id) "  # nosec B608 - _RECORDED is a module constant; values are bound
            "WHERE " + _RECORDED + " AND e.path_text >= ? AND e.path_text < ? LIMIT 10000", (h, h[:-1] + "0"))}
    finally:
        conn.close()


def files(query: str = "", limit: int = 200, days: int = 0) -> Dict[str, Any]:
    """Every file an agent is on record writing or deleting, most recently touched first.
    ``days`` counts only what happened in that window (0 = all time)."""
    _ensure_path_index()
    from prismor.runtime.store import _since_filter
    keep = _since_filter(days * 24)
    where, since = _RECORDED, ()
    if days > 0:
        # Pick the rows from the (ts, type) index first: walking every write on record takes 15 s on
        # a big store. A day of slack for timestamps with a UTC offset; ``keep`` makes the exact cut.
        where = "e.id IN (SELECT id FROM events WHERE +type = 'file_write' AND ts >= ?) AND " + _RECORDED  # nosec B608 - _RECORDED is a module constant; values are bound
        since = ((datetime.now(timezone.utc) - timedelta(days=days + 1)).strftime("%Y-%m-%d"),)
    conn = _db()
    if conn is None:
        return {"files": []}
    try:
        # One pass: the raw events are most of the store, so read each once. A relative path is only
        # known once joined to its cwd. A multi-file patch stores only its first path in path_text;
        # the rest are in the raw event.
        rows = conn.execute(
            "SELECT e.path_text, CASE WHEN substr(e.path_text, 1, 1) IN ('/', '~') THEN NULL "  # nosec B608 - where is built from module constants; values are bound
            "ELSE json_extract(e.raw_json, '$.metadata.cwd') END, e.session_id, e.ts, s.agent, "
            "CASE WHEN e.raw_json LIKE '%patch_paths%' OR e.raw_json LIKE '%*** Delete File:%' THEN e.raw_json END "
            "FROM events e LEFT JOIN sessions s USING(session_id) WHERE " + where, since,
        ).fetchall()
    finally:
        conn.close()
    merged: Dict[str, Dict[str, Any]] = {}

    # "wrote" and "gone" are the newest write and deletion: a file deleted
    # after its last write lists as deleted instead of dropping out of view.
    def add(p: str, sid: Any, ts: Any, agent: Any, deleted: bool = False) -> None:
        if query.lower() not in p.lower() or not keep(ts):
            return
        f = merged.setdefault(p, {"path": p, "sids": set(), "n": 0, "last": "", "agents": set(),
                                  "wrote": "", "gone": ""})
        if sid not in f["sids"]:
            f["sids"].add(sid)
            f["n"] += 1  # ponytail: may double-count a session that also used Edit on the file
        f["last"] = max(f["last"], ts or "")
        f["gone" if deleted else "wrote"] = max(f["gone" if deleted else "wrote"], ts or "")
        if agent:
            f["agents"].add(agent)

    deletes: List[Tuple[str, Any, Any, Any]] = []
    for p, cwd, sid, ts, agent, raw in rows:
        if p:
            add(_abs_path(p, cwd), sid, ts, agent)
        if not raw:
            continue
        try:
            meta = json.loads(raw or "{}").get("metadata") or {}
        except ValueError:
            continue
        cwd = meta.get("cwd")
        for p in (meta.get("patch_paths") or [])[1:]:  # the first is already in path_text
            add(_abs_path(p, cwd), sid, ts, agent)
        patch = _patch_of({"input": (meta.get("raw") or {}).get("tool_input") or {}})
        deletes += [(_abs_path(p, cwd), sid, ts, agent) for p, d in _patch_sections(patch).items()
                    if d[:1] == [_DELETED + " by the patch"]]
    shell = _shell_writes()
    who: Dict[str, str] = {}
    conn = _db()
    if conn is not None and shell:
        try:
            sids = {w["sessionId"] for w in shell}
            who = {sid: agent for sid, agent in conn.execute("SELECT session_id, agent FROM sessions") if sid in sids}
        finally:
            conn.close()
    for w in shell:
        if w["deleted"]:
            deletes.append((w["path"], w["sessionId"], w["ts"], who.get(w["sessionId"])))
        else:
            add(w["path"], w["sessionId"], w["ts"], who.get(w["sessionId"]))
    # A deleted folder or glob marks the known files it took with it; a plain
    # path is listed as itself, even if no agent wrote it first.
    deletes = [d for d in deletes if keep(d[2])]
    known = sorted(set(merged) | (_written_under({d[0] for d in deletes}) if days > 0 else set()))
    by_dir: Dict[str, List[str]] = defaultdict(list)
    for p in known:
        by_dir[os.path.dirname(p)].append(p)
    for gone, sid, ts, agent in deletes:
        if _GLOB.search(gone):
            hit = [p for p in by_dir.get(os.path.dirname(gone), ()) if _removes(gone, p)]
        else:  # the files under it, a contiguous run of the sorted paths
            head = gone.rstrip("/") + "/"
            i = bisect.bisect_left(known, head)
            hit = list(itertools.takewhile(lambda p: p.startswith(head), known[i:i + 10000]))
        for p in hit or [gone]:
            if hit or not _GLOB.search(gone):
                add(p, sid, ts, agent, deleted=True)
    out = sorted(merged.values(), key=lambda f: f["last"], reverse=True)[:limit]
    return _redact({"files": [{"path": f["path"], "sessions": f["n"], "last": f["last"],
                               "deleted": bool(f["gone"]) and f["gone"] >= f["wrote"],
                               "agents": sorted(a for a in f["agents"] if a)} for f in out]})


def _command_key(detail: str) -> str:
    """`cd x && FOO=1 npm test -- -k a | tail` -> `npm test`: the command, not the invocation.

    The last step of a chain is the one that ran last, so the one that failed.
    """
    cmd = re.split(r"&&|;", re.split(r"(?<!\|)\|(?!\|)", detail)[0])[-1]
    words = [w for w in cmd.split() if not re.fullmatch(r"[A-Z_][A-Z0-9_]*=\S*|\d?>&?\S*", w)]
    return " ".join(words[:3] if len(words) > 2 and words[1] == "-m" else words[:2])


# {session id: (stamp of its transcripts, its failures, what Prismor stopped)}, least recently used first.
_FAILURES: Dict[str, Tuple[Any, List[Tuple[str, str, str]], Optional[List[Dict[str, Any]]]]] = {}
_FAILURES_MAX = 512
_FAILURES_LOCK = threading.Lock()


def _transcript_stamp(session_id: str) -> Optional[Tuple[Any, ...]]:
    """Changes when the session's transcript or one of its subagents' does; None without a transcript."""
    conn = _db()
    if conn is None:
        return None
    try:
        path = _transcript_path(conn, session_id)
    finally:
        conn.close()
    if not path:
        return None
    try:
        return tuple((str(p), st.st_mtime_ns, st.st_size)
                     for p in [Path(path), *sorted(Path(path).with_suffix("").glob("subagents/**/*.jsonl"))]
                     for st in [p.stat()])
    except OSError:
        return None


def _failures(session_id: str) -> Tuple[List[Tuple[str, str, str]], Optional[List[Dict[str, Any]]]]:
    """(command key, tool, error line) of each failed call, and the calls Prismor stopped
    (None without a transcript: the recorded events cannot say whether a pause let a call run).
    Transcripts run to hundreds of MB across a window, so each session is parsed again only
    when its files change."""
    stamp = _transcript_stamp(session_id)  # before the read: a line added during it counts as a change
    hit = _FAILURES.pop(session_id, None)
    if hit is None or stamp is None or hit[0] != stamp:
        calls, meta = session_calls(session_id, links=False)
        hit = (stamp, [((_command_key(c["detail"]) if c["tool"] == "Bash" else "") or c["tool"], c["tool"],
                        _error_line(c["error"])) for c in calls if c["error"] and not c["denied"]],
               [{**_public(c), "by": c["by"], "sessionId": session_id} for c in calls
                if c["denied"] and c["by"] in ("prismor", "timeout")] if meta.get("source") == "transcript" or not calls else None)
        if stamp is None or meta.get("source") != "transcript":  # events are cheap to read, and have no stamp
            return hit[1:]
    _FAILURES[session_id] = hit
    while len(_FAILURES) > _FAILURES_MAX:
        del _FAILURES[next(iter(_FAILURES))]
    return hit[1:]


def friction(workspace: Optional[str] = None, days: int = 14, max_sessions: int = 40) -> Dict[str, Any]:
    """Failures that recur across sessions: the things worth a line in AGENTS.md.
    ``stops`` lists the calls Prismor stopped in those sessions, newest first."""
    conn = _db()
    if conn is None:
        return {"days": days, "sessions": 0, "patterns": [], "stops": [], "stopsTotal": 0, "stopsUnread": 0}
    try:
        sids = [r[0] for r in conn.execute(
            "SELECT session_id FROM sessions WHERE updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) "
            "AND (? IS NULL OR workspace_path = ?) ORDER BY updated_at DESC LIMIT ?",
            (f"-{int(days)} days", workspace, workspace, max_sessions + 1))]
    finally:
        conn.close()
    capped, sids = len(sids) > max_sessions, sids[:max_sessions]
    groups: Dict[str, Dict[str, Any]] = {}
    with _FAILURES_LOCK:  # a refresh waits for the read already running instead of starting a second one
        read = [(sid, *_failures(sid)) for sid in sids]
    stops = sorted((s for _, _, stopped in read for s in stopped or ()), key=lambda s: s["ts"], reverse=True)
    for sid, (key, tool, error) in ((sid, f) for sid, failed, _ in read for f in failed):
        g = groups.setdefault(key, {"command": key, "tool": tool, "count": 0,
                                    "sessions": set(), "errors": Counter()})
        g["count"] += 1
        g["sessions"].add(sid)
        g["errors"][error] += 1
    patterns = []
    for g in groups.values():
        if len(g["sessions"]) < 2:
            continue
        err, _ = g["errors"].most_common(1)[0]
        patterns.append({"command": g["command"], "tool": g["tool"], "failures": g["count"],
                         "sessions": len(g["sessions"]), "error": err,
                         "agentsMd": f"- `{g['command']}` has failed in {len(g['sessions'])} sessions: {_clip(err, 160)}"})
    patterns.sort(key=lambda p: (-p["sessions"], -p["failures"]))
    return _redact({"days": days, "sessions": len(sids), "capped": capped, "patterns": patterns[:25],
                    "stops": stops[:100], "stopsTotal": len(stops),
                    # Sessions whose stops are not known, so "none" is never claimed for them.
                    "stopsUnread": sum(stopped is None for _, _, stopped in read)})


def on_failure(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """PostToolUseFailure hook: tell the agent when it is retrying the same failing call.

    Only failures reach this hook, so successful calls pay nothing. The count
    lives in one small per-session file; a loop is the same tool + input.
    """
    sid = str(payload.get("session_id") or "")
    tool = str(payload.get("tool_name") or "")
    inp = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    if not sid:
        return None
    key = f"{tool}:{_detail(tool, inp)}"
    state = prismor_home() / "loops" / f"{re.sub(r'[^A-Za-z0-9_-]', '_', sid)}.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    with locked_json_update(state) as counts:
        counts[key] = n = int(counts.get(key, 0)) + 1
    if n < LOOP_MIN:
        return None
    return {"hookSpecificOutput": {
        "hookEventName": "PostToolUseFailure",
        "additionalContext": (
            f"Prismor: this exact {tool} call has now failed {n} times in this session "
            f"({_error_line(str(payload.get('error') or ''))}). Retrying it unchanged will fail again: "
            "read the error, check the assumption behind the call, and change approach."),
    }}


# Claude Code feeds these back as user turns; nobody typed them.
_INJECTED_PROMPT = ("<task-notification", "<agent-message")


def _asked(conn: sqlite3.Connection, sid: str, before_id: int) -> str:
    """The last prompt a person typed before event ``before_id``.

    A background task finishing or a subagent reporting back arrives as a
    prompt too, so "asked:" showed a wall of escaped XML instead of the
    request that led to the write. A message from another session is that
    request, so it stays, with its sender named.
    """
    from prismor.runtime.attribution import prompt_label
    for (text,) in conn.execute(
        "SELECT json_extract(raw_json, '$.metadata.raw.prompt') FROM events WHERE session_id = ? "
        "AND type = 'prompt' AND id < ? ORDER BY id DESC LIMIT 50", (sid, before_id),
    ):
        if html.unescape(str(text or "")).lstrip().startswith(_INJECTED_PROMPT):
            continue
        text = html.unescape(prompt_label(str(text or ""))).strip()
        if text:
            return text[:600]
    return ""


def _clip(s: str, n: int = 110) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


_STOP_HEADS = (("Blocked by Prismor", ("prismor",)), ("Blocked by a Prismor timeout", ("timeout",)),
               ("Stopped by something else", ("auto", "user", "other")))
_STOP_WHO = {"auto": "auto mode", "user": "you", "other": "another hook, a permission rule or a cancelled call"}


def _format_stops(r: Dict[str, Any], groups: Any) -> List[str]:
    out: List[str] = []
    for head, who in groups:
        calls = [c for c in r.get("deniedCalls") or [] if c.get("by") in who]
        total = sum((r.get("stops") or {}).get(by, 0) for by in who)
        if calls:
            out += ["", f"{head} ({total})" + (f", last {len(calls)} shown" if total > len(calls) else "")]
        for c in calls:
            out.append(f"  {(c.get('ts') or '')[:19]}  {c.get('tool')}: {_clip(c.get('detail') or '')}")
            out += [f"    by {_STOP_WHO[c['by']]}"] if c["by"] in _STOP_WHO else []
            out += [f"    → {c['error']}"] if c.get("error") else []
    return out


def format_stops(r: Dict[str, Any]) -> str:
    """Everything Prismor stopped in the recent sessions, newest first."""
    stops = r.get("stops") or []
    window = (f"the newest {r['sessions']} sessions of the last {r['days']} days" if r.get("capped")
              else f"the last {r['days']} days ({r['sessions']} sessions)")
    unread = r.get("stopsUnread") or 0
    note = (f"{unread} of these sessions left no transcript Prismor can read, so blocks in them are not listed. "
            "Check one with: prismor rca <session>") if unread else ""
    if not stops:
        return f"No blocked call found in {window}." + (f"\n{note}" if note else "")
    total = r.get("stopsTotal", len(stops))
    out = [f"{total} calls blocked in {window}, newest first" + (f" (last {len(stops)} shown)" if total > len(stops) else "")]
    for s in stops:
        out += ["", f"{s['ts'][:19]}  session {s['sessionId'][:8]}" + ("  Prismor timed out" if s["by"] == "timeout" else ""),
                f"  {s['tool']}: {_clip(s['detail'])}", f"    → {s['error']}"]
    return "\n".join(out + ["", note or "One session in full: prismor rca <session>"])


def format_rca(r: Dict[str, Any]) -> str:
    out = [f"Session {r['sessionId']}" + (f"  (branch {r['branch']})" if r.get("branch") else ""),
           f"{r['calls']} calls · {r['failures']} failed · {r['denied']} denied"]
    if r.get("source") == "events" and not r.get("outcomes"):
        out.append("(this agent's hooks don't report outcomes; failures are unknown)")
    out += _format_stops(r, _STOP_HEADS[:2])
    if r.get("source") == "events" and (r.get("stops") or {}).get("prismor"):
        out.append("  (from Prismor's own record: if Prismor was paused at the time, the call ran)")
    f = r.get("firstFailure")
    if f and not any(l["detail"] == f["detail"] for l in r.get("loops") or []):
        out += ["", "First failure", f"  {f['ts'][:19]}  {f['tool']}: {_clip(f['detail'])}", f"    → {f['error']}"]
        if f["before"]:
            out += ["  after:"] + [f"    {b['tool']}: {_clip(b['detail'], 100)}" for b in f["before"]]
    for l in r.get("loops") or []:
        spent = f", {l['tokens']:,} tokens" if l["tokens"] else ""
        out += ["", f"Loop: failed {l['count']}× ({l['first'][11:19]}–{l['last'][11:19]}{spent})",
                f"  {l['tool']}: {_clip(l['detail'])}", f"    → {l['error']}"]
    for v in r.get("reverts") or []:
        out.append(f"Reverted an earlier edit: {v['path']} at {v['ts'][11:19]}")
    for c in r.get("churn") or []:
        out.append(f"Rewritten {c['writes']}×: {c['path']}")
    denied = r.get("deniedCalls") or []
    out += _format_stops(r, _STOP_HEADS[2:])
    if not (f or denied or r.get("loops") or r.get("reverts") or r.get("churn")):
        out += ["", "Nothing went wrong that the record shows."]
    return "\n".join(out)


def _diff_text(lines: List[str], indent: str = "  ") -> List[str]:
    import sys
    color = sys.stdout.isatty()
    paint = {"+": "\033[32m", "-": "\033[31m", "@": "\033[36m"}
    return [indent + (paint.get(l[:1], "") + l + "\033[0m" if color and l[:1] in paint else l) for l in lines]


def format_changes(r: Dict[str, Any]) -> str:
    out = [r["prDescription"]]
    for f in r["files"]:
        out += ["", f"{f['path']}  +{f['added']} −{_removed(f)}"] + _diff_text(f["diff"])
        if f.get("truncated"):
            out.append("  …")
    if r["commands"]:
        out += ["", "## Commands run", *[f"- `{_clip(c, 140)}`" for c in r["commands"]]]
    return "\n".join(out)


def format_blame(r: Dict[str, Any]) -> str:
    head = r["path"] + (f":{r['line']}  {_clip(r['text'], 80)}" if r.get("line") else "")
    if not r["writes"]:
        return head + "\nNo agent write to this " + ("line" if r.get("line") else "file") + " is on record."
    out = [head]
    for w in r["writes"]:
        out += ["", f"{w['ts'][:19]}  {w['agent'] or 'agent'}  session {w['sessionId']}  +{w['added']} −{_removed(w)}"
                + ("  deleted" if w.get("deleted") else ""),
                f"  asked: {_clip(' '.join(w['prompt'].split()), 160) or '(no prompt recorded)'}"]
        out += _diff_text(w["diff"][:20], "    ") + (["    …"] if len(w["diff"]) > 20 else [])
    return "\n".join(out)


def format_friction(r: Dict[str, Any]) -> str:
    if not r["patterns"]:
        return f"No failure repeated across the last {r['sessions']} sessions ({r['days']} days)."
    window = (f"newest {r['sessions']} sessions of the last {r['days']} days" if r.get("capped")
              else f"last {r['days']} days ({r['sessions']} sessions)")
    out = [f"Recurring failures, {window}. Paste into AGENTS.md:", ""]
    return "\n".join(out + [p["agentsMd"] for p in r["patterns"]])


if __name__ == "__main__":
    assert _command_key("cd /x && FOO=1 npm test -- -k a") == "npm test"
    assert _command_key("pytest tests/a.py -q") == "pytest tests/a.py"
    assert _command_key("ls -la && python3 -m pytest -q 2>&1 | tail -40") == "python3 -m pytest"
    assert _error_line("Exit code 1\n\nModuleNotFoundError: x") == "ModuleNotFoundError: x"
    assert _error_line("Exit code 1\nTraceback (most recent call last):\n  File x\nKeyError: 'a'") == "KeyError: 'a'"
    c = {"tool": "MultiEdit", "input": {"edits": [{"old_string": "a", "new_string": "b"}]}}
    assert _edit_pairs(c) == [("a", "b")]
    assert _runs_tests("cd x && FOO=1 python3 -m pytest -q | tail") and not _runs_tests("cat tests/*.py pytest.ini")
    assert _runs_tests("cat > t.py <<'EOF'\nfrom pytest import approx\nEOF\npython3 -m pytest -q")
    assert not _runs_tests("cat > t.py <<'EOF'\npytest -q\nEOF")
    two = "cat > a.py <<'EOF'\nA\nEOF\ncat > b.py <<EOF\nB\nEOF"
    assert {p.rsplit("/", 1)[1]: d[1:] for p, d in _shell_write_diffs(two, "/r")} == {"a.py": ["+A"], "b.py": ["+B"]}
    assert _OUTPUT_FAIL.search("..F\n=== 1 failed, 2 passed in 0.1s ===")
    assert _OUTPUT_FAIL.search("ERROR collecting tests/test_x.py")
    assert _error_line("Exit code 2\n=== ERRORS ===\nERROR collecting t.py\nE   ModuleNotFoundError: No module named 'x'") \
        == "ModuleNotFoundError: No module named 'x'"
    assert not _OUTPUT_FAIL.search("grep: 0 failed lookups\nall good")
    print("ok")
