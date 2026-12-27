"""Who started a turn, and which session a transcript continues.

Things a session trail could not tell apart:

* A prompt the person typed inside a Claude desktop side session arrives
  wrapped in a long ``<system-reminder>`` the app adds, so the first 400
  characters (the title, the trail preview) are all wrapper.
* A task brief written by the parent session ("Task (from the session that
  started this one)") reads like a person's prompt but was written by an agent.
* A Stop hook that exits 2 makes Claude take another turn. No
  ``UserPromptSubmit`` fires for it; the transcript records the feedback as an
  ``isMeta`` user row starting ``Stop hook feedback:\\n[<command>]: …``.
* A Claude Projects thread wraps every prompt: ``<relay from="coordinator">``
  when the project's coordinator session wrote it, ``<wake>`` when a person did.

And when the desktop app resumes a session it can start a new session id
whose transcript is a full copy of the old one (same entry ``uuid`` values,
``sessionId`` rewritten). Prismor then shows two unlinked sessions and counts
the copied history twice. `lineage` links them by the shared first uuid.
"""
from __future__ import annotations

import json
import os
import re
import textwrap
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

_SIDE_SESSION = "You are a session started from another session"
# "Task (from the session that started this one)", and since the app's late-2026
# briefs, "Background (from the session …)".
_PARENT_TASK = re.compile(r"^\w+ \(from the session that started this one\)")
# A message one desktop session sent another (SendMessage between sessions).
_PEER = re.compile(r'<cross-session-message from="([^"]*)"(?: from-name="([^"]*)")?[^<>]*>(.*?)(?:</cross-session-message>|$)', re.S)
_HOOK_FEEDBACK = re.compile(r"^(\w+) hook feedback:\s*\n?\[(.*?)\]:\s*(.*)", re.S)

# The file open in the editor, which the IDE extension puts before the prompt.
_OPEN_FILE = re.compile(r"\s*<ide_opened_file>.*?</ide_opened_file>", re.S)

# Claude Projects wrappers. Undocumented, read off captured sessions, so any
# shape not matched here is left as it was. A prompt's text is untrusted and
# anyone can type these tags: what is read here labels a prompt for people, and
# must never decide what is screened or allowed.
_UPLOADS = re.compile(r'(?:\s*@"[^"\n]*")+\s*')
_MESSAGE = re.compile(r"<message(\s[^<>]*)>(.*?)(?:</message>|\Z)", re.S)
_ATTACHMENT = re.compile(r"<attachment(?:\s[^<>]*)?>(?:</attachment>)?")
_RELAY_TAG = re.compile(r"(</?(?:note|cited)(?:\s[^<>]*)?>)")
_NARRATION = re.compile(r"The (?:notes?|messages?) below |The server wrote the rest of this relay")


def _attr(attrs: str, name: str) -> str:
    m = re.search(rf'\s{name}="([^"]*)"', attrs)
    return " ".join(m.group(1).split())[:80] if m else ""


def _wrapped(text: str, tag: str) -> Optional[Tuple[str, str]]:
    """``(attributes, body)`` when ``<tag>`` holds all of ``text``. A missing end
    tag is a stored prompt cut short; text after one is not this wrapper, and
    reading only the inside would hide it."""
    m = re.match(rf"<{tag}((?:\s[^<>]*)?)>", text)
    if not m:
        return None
    body, end = text[m.end():], f"</{tag}>"
    if body.endswith(end):
        body = body[:-len(end)]
    elif end in body:
        return None
    return m.group(1), body


def _dedent(text: str) -> str:
    """Drop the indent a wrapper gave its body; the first line may sit on the tag's own line."""
    first, _, rest = text.partition("\n")
    if first.strip():
        return (first.strip() + "\n" + textwrap.dedent(rest)).strip()
    return textwrap.dedent(rest).strip()


def _relay(said: str) -> Optional[Tuple[Dict[str, str], str]]:
    """``(sender, text)`` of what a project's coordinator session wrote to a thread:
    its own ``<note>`` and the messages it cites, the person's marked ``Person:``."""
    found = _wrapped(said, "relay")
    if not found or _attr(found[0], "from") != "coordinator":
        return None
    parts: List[str] = []
    inside: List[Tuple[str, str]] = []      # (tag, author) of each open block
    for i, bit in enumerate(_RELAY_TAG.split(found[1])):
        if i % 2:
            tag = "note" if "note" in bit[:6] else "cited"
            if not bit.startswith("</"):
                # The coordinator writes the note, so a citation in it proves nothing.
                noted = tag == "note" or (inside and inside[-1][1] == "note")
                inside.append((tag, "note" if noted else _attr(bit[:-1], "author")))
            elif inside and inside[-1][0] == tag:
                inside.pop()
            continue
        text = _dedent(bit)
        if not inside:      # the server's own lines, which say who wrote what
            text = "\n".join(ln for ln in text.splitlines() if not _NARRATION.match(ln.strip())).strip()
        if text:
            parts.append(f"Person: {text}" if inside and inside[-1][1] == "user" else text)
    if not parts:
        return None
    return {"session": _attr(found[0], "session"), "name": "coordinator"}, "\n\n".join(parts)


def _wake(said: str) -> str:
    """What a person wrote in a project thread to wake the agent, or "".

    Only when exactly one message is the trigger: a second one could be a tag
    typed inside someone else's message."""
    uploads = _UPLOADS.match(said)
    found = _wrapped(said[uploads.end():] if uploads else said, "wake")
    asked = [m for m in _MESSAGE.finditer(found[1]) if _attr(m.group(1), "trigger") == "true"] if found else []
    if len(asked) != 1 or _attr(asked[0].group(1), "from") != "human":
        return ""
    return _dedent(_ATTACHMENT.sub("", asked[0].group(2)))


def _without_reminders(text: str) -> str:
    """``text`` with each ``<system-reminder>`` block replaced by a space.

    Not a regex: a lazy ``.*?`` reads to the end again for every tag left open,
    and this runs in the prompt hook, which has a time limit."""
    opening, closing = "<system-reminder>", "</system-reminder>"
    out, at = [], 0
    while True:
        start = text.find(opening, at)
        end = text.find(closing, start) if start >= 0 else -1
        if end < 0:
            return "".join(out) + text[at:]
        out += [text[at:start], " "]
        at = end + len(closing)


def _unwrap(text: str) -> str:
    """A prompt without the reminders and the open file the app put around it."""
    said = _without_reminders(text or "").strip()
    opened = _OPEN_FILE.match(said)
    return said[opened.end():].strip() if opened else said


def coordinator_relay(text: str) -> Optional[Tuple[Dict[str, str], str]]:
    """``(sender, text)`` when a Claude Project's coordinator session wrote the prompt."""
    return _relay(_unwrap(text))


def prompt_origin(text: str) -> Tuple[str, str]:
    """``(origin, said)`` for a prompt: who sent it and its text minus wrappers.

    origin is ``user`` (a person typed it), ``session`` (the brief of the session
    that started this one), ``peer`` (a message another session sent, a Claude
    Project's coordinator included), ``hook``
    (an agent hook's feedback) or ``harness`` (the app injected it and nobody
    typed anything).
    """
    text = text or ""
    hook = _HOOK_FEEDBACK.match(text.lstrip())
    if hook:
        return "hook", hook.group(3).strip()
    said = _unwrap(text)
    # Before _PEER, which looks anywhere: these can quote such a message.
    relay = _relay(said)
    if relay:
        return "peer", relay[1]
    woke = _wake(said)
    if woke:
        return "user", woke
    peer = _PEER.search(said)
    if peer:
        return "peer", peer.group(3).strip()
    if _PARENT_TASK.match(said):
        return "session", said
    if not said:
        return "harness", ""
    return "user", said


def peer_sender(text: str) -> Optional[Dict[str, str]]:
    """``{"session": id, "name": title}`` of the session that sent a peer message.
    The id is the desktop app's (``local_…``), or a cloud one for a coordinator."""
    said = _unwrap(text)
    relay = _relay(said)
    if relay:
        return relay[0]
    m = _PEER.search(said)
    if not m:
        return None
    return {"session": m.group(1)[:80], "name": (m.group(2) or "")[:200]}


def prompt_label(text: str) -> str:
    """A prompt as a title or a quote: its text, after its sender when that was
    another session, so an agent's words never read as what the person asked."""
    origin, said = prompt_origin(text)
    if origin != "peer" or not said:
        return said
    name = (peer_sender(text) or {}).get("name", "")
    who = "coordinator session" if coordinator_relay(text) else f'session "{name}"' if name else "another session"
    return f"From {who}: {said}"


# --- spawn links (Claude desktop app) -------------------------------------
#
# The desktop app keeps one JSON record per session. A session another session
# started carries ``spawnedFrom.sessionId`` (the parent's app id, ``local_…``)
# and ``cliSessionId``, the Claude Code session id Prismor's hooks see. That is
# the only place the parent is written down: the child's hooks get no parent
# id, and the brief text names no session.

def _app_sessions_root() -> Optional[Path]:
    env = os.environ.get("PRISMOR_CLAUDE_APP_SESSIONS")
    if env:
        return Path(env)
    home = Path.home()
    # Only macOS is confirmed (read from a real app install). The rest are the
    # app's usual per-OS data dirs: Windows %APPDATA%, the Store (MSIX) build,
    # which keeps %APPDATA% inside its package folder, and Linux ~/.config.
    # Neither the st3ve (Linux) nor the Windows test VM has the desktop app.
    local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
    bases = [home / "Library" / "Application Support" / "Claude",
             Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming") / "Claude",
             *sorted((local / "Packages").glob("Claude_*/LocalCache/Roaming/Claude")),
             home / ".config" / "Claude"]
    for base in bases:
        if (base / "claude-code-sessions").is_dir():
            return base / "claude-code-sessions"
    return None


@lru_cache(maxsize=4096)
def _app_record_at(path: str, _mtime: int) -> Tuple[str, Tuple[str, ...], str, str]:
    """(app id, Claude session ids, parent app id, title) of one app record."""
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return "", (), "", ""
    if not isinstance(d, dict):
        return "", (), "", ""
    clis = tuple(dict.fromkeys(str(d[k]) for k in ("cliSessionId", "lastAssistantCliSessionId") if d.get(k)))
    parent = d.get("spawnedFrom") if isinstance(d.get("spawnedFrom"), dict) else {}
    return str(d.get("sessionId") or ""), clis, str(parent.get("sessionId") or ""), str(d.get("title") or "")[:200]


def _app_records() -> List[Tuple[str, Tuple[str, ...], str, str]]:
    root = _app_sessions_root()
    if root is None:
        return []
    out = []
    # ponytail: stats every record on each call (json parse is cached per mtime);
    # index by directory mtime if a session view ever gets slow on large app histories.
    for p in root.glob("*/*/local_*.json"):
        try:
            out.append(_app_record_at(str(p), p.stat().st_mtime_ns))
        except OSError:
            continue
    return [r for r in out if r[0]]


def _ref(rec: Tuple[str, Tuple[str, ...], str, str]) -> Dict[str, str]:
    return {"session": rec[1][0] if rec[1] else rec[0], "app_id": rec[0], "title": rec[3]}


def spawn_links(session_id: str) -> Dict[str, Any]:
    """``{"spawned_from": ref, "spawned": [ref, …]}`` for a Claude session id.

    A ref is ``{"session": <Claude session id>, "app_id": "local_…", "title"}``.
    Empty when the app keeps no record of the session (CLI, other machine).
    """
    recs = _app_records()
    mine = next((r for r in recs if session_id in r[1] or session_id == r[0]), None)
    if mine is None:
        return {}
    out: Dict[str, Any] = {}
    if mine[2]:
        parent = next((r for r in recs if r[0] == mine[2]), None)
        out["spawned_from"] = _ref(parent) if parent else {"session": mine[2], "app_id": mine[2], "title": ""}
    kids = [_ref(r) for r in recs if r[2] == mine[0]]
    if kids:
        out["spawned"] = kids
    return out


def claude_session_for(app_id: str) -> str:
    """The Claude session id behind a desktop app id (``local_…``), or ``""``."""
    return app_session(app_id).get("session", "")


def app_session(app_id: str) -> Dict[str, str]:
    """``{"session": <Claude session id or "">, "title"}`` of a desktop app id, or ``{}``."""
    root = _app_sessions_root()
    if root is None or not re.fullmatch(r"local_[\w-]+", app_id):
        return {}
    # The record's file is named after its id: read that one, not all of them.
    rec = None
    for p in root.glob(f"*/*/{app_id}.json"):
        try:
            rec = _app_record_at(str(p), p.stat().st_mtime_ns)
        except OSError:
            continue
        if rec[0] == app_id:
            break
        rec = None
    return {"session": rec[1][0] if rec[1] else "", "title": rec[3]} if rec else {}


def hook_name(command: str) -> str:
    """``wiki-stop-capture.sh`` from a quoted hook command line."""
    for tok in reversed(re.findall(r'"([^"]+)"|(\S+)', command)):
        word = tok[0] or tok[1]
        if "/" in word or word.endswith((".sh", ".py", ".js", ".mjs")):
            return os.path.basename(word.rstrip("/"))
    return command.strip()[:80]


def stop_hook_trigger(rows: List[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    """The hook feedback that started the latest Claude turn, if a hook did.

    ``rows`` is the tail of the transcript. The turn was hook-started when the
    newest user row that is not a tool result is an ``isMeta`` hook-feedback row.
    """
    for row in reversed(rows):
        if row.get("type") != "user" or row.get("toolUseResult") is not None:
            continue
        content = (row.get("message") or {}).get("content")
        if isinstance(content, list):
            if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
                continue
            content = "\n".join(str(b.get("text") or "") for b in content if isinstance(b, dict))
        hit = _HOOK_FEEDBACK.match(str(content or "").lstrip()) if row.get("isMeta") else None
        if not hit:
            return None
        return {"event": hit.group(1), "hook": hook_name(hit.group(2)), "message": hit.group(3).strip()[:500]}
    return None


# --- lineage ---------------------------------------------------------------

_HEAD_LINES = 200  # the first uuid sits within the first few rows
_UUID = re.compile(r'"uuid":\s*"([^"]+)"')


def _first_uuid(path: Path) -> str:
    try:
        return _first_uuid_at(str(path), path.stat().st_mtime_ns)
    except OSError:
        return ""


@lru_cache(maxsize=4096)
def _first_uuid_at(path: str, _mtime: int) -> str:
    """Cached per (path, mtime): a session view or friction() pass checks every
    sibling transcript, and the first rows of a transcript never change."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= _HEAD_LINES:
                    break
                if '"uuid"' not in line:
                    continue
                try:
                    uid = json.loads(line).get("uuid")
                except ValueError:
                    continue
                if uid:
                    return str(uid)
    except OSError:
        pass
    return ""


def _uuids(path: Path) -> Set[str]:
    out: Set[str] = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = _UUID.search(line)
                if m:
                    out.add(m.group(1))
    except OSError:
        pass
    return out


def _born(path: Path) -> float:
    st = path.stat()
    # ponytail: birth time where the OS keeps it (macOS, Windows), else mtime of
    # the first write we can see; a parent rewritten after the fork can then look
    # newer than its child. Compare first divergent rows if that ever matters.
    return getattr(st, "st_birthtime", None) or st.st_ctime


def lineage(transcript: str) -> Dict[str, Any]:
    """``{"from": sid, "as": [sid, …], "inherited": {uuid, …}}`` for a Claude transcript.

    Siblings in the same project directory that start with the same entry uuid
    are copies of one conversation; the earliest-created is the original.
    ``inherited`` is the set of rows this transcript copied from its parent.
    """
    path = Path(transcript) if transcript else None
    if path is None or path.suffix != ".jsonl" or not path.is_file():
        return {}
    root = _first_uuid(path)
    if not root:
        return {}
    try:
        mine = _born(path)
        kin = [(p, _born(p)) for p in path.parent.glob("*.jsonl")
               if p != path and _first_uuid(p) == root]
    except OSError:
        return {}
    older = [k for k in kin if k[1] < mine]
    out: Dict[str, Any] = {}
    if older:
        parent = max(older, key=lambda k: k[1])[0]
        out["from"] = parent.stem
        out["inherited"] = _uuids(parent)
    later = sorted((k for k in kin if k[1] > mine), key=lambda k: k[1])
    if later:
        out["as"] = [p.stem for p, _ in later]
    return out
