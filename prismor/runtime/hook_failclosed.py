"""What a hook does when it crashes before it can decide.

Standard library only, and no ``prismor`` imports: the generated launcher
(``hook-dispatch.py``) loads this file by path when the rest of the package
cannot be imported, so it has to work with a broken or half-upgraded install.

Exit-code hosts read any nonzero exit other than 2 as "hook errored" and run the
tool, and JSON-on-stdout hosts allow when nothing is printed, so an uncaught
exception would otherwise open every call.
"""
import functools
import io
import json
import os
import sys
from contextlib import contextmanager
from typing import Callable, Iterator, List, Optional

# Tools that only look. A crashed enforce hook still lets these run so the
# person can see what broke; everything else is denied.
READ_ONLY_TOOLS = {"Read", "Grep", "Glob", "LS", "view", "read", "read_file", "grep", "glob", "list_dir"}

# Hosts that read a JSON deny on stdout (exit 0) instead of exit code 2.
_JSON_DENY_EXIT0 = ("copilot", "qwen", "antigravity")

# hooks.CURSOR_PERMISSION_EVENTS in lower case; this file cannot import it.
_CURSOR_PERMISSION_EVENTS = ("pretooluse", "beforeshellexecution", "beforemcpexecution", "beforereadfile")


def _pass_code(agent: str) -> int:
    """Exit code that lets an unscreened call through. Most hosts run the tool
    on exit 1; the Antigravity app refuses every call on it (seen live 12-08,
    while the agy CLI runs it), and both run on exit 0 with nothing printed.
    Claude Code counts exit 1 as a failed hook, which an enforce install's
    ``onFailure: "block"`` turns into a refusal, so a crash on a read would no
    longer let the person look at what broke. Cursor's ``failClosed`` does the
    same, and Copilot denies on any nonzero exit before a tool runs."""
    return 0 if agent in ("antigravity", "claude", "copilot", "cursor") else 1


def copilot_decision(decision: str, reason: str, event: str = "PreToolUse") -> str:
    """Copilot's hook verdict line, honored by every host that loads the file.

    Copilot CLI reads the flat keys. VS Code agent mode also loads
    ``~/.copilot/hooks/`` and ``.github/hooks/``, and its Local harness reads
    only ``hookSpecificOutput`` (microsoft/vscode @ 5b37b7c, chatHookService.ts),
    so a flat-only deny there let the tool run.
    """
    return json.dumps({
        "permissionDecision": decision, "permissionDecisionReason": reason,
        "hookSpecificOutput": {"hookEventName": event, "permissionDecision": decision,
                               "permissionDecisionReason": reason},
    }) + "\n"


def _org_enforces(agent: str) -> bool:
    """Does the org policy force enforce over this hook's ``--mode observe``?

    Read from the note ``remote_policy`` leaves after each policy load, because
    nothing else of the package may work here. ponytail: one mode per device, so
    a crash also denies in a personal repo the org policy does not cover.
    """
    home = os.environ.get("PRISMOR_HOME") or os.path.join("~", ".prismor")
    for d in (os.path.expanduser(home), "/etc/prismor", "/Library/Application Support/Prismor",
              "C:\\ProgramData\\Prismor"):
        try:
            with open(os.path.join(d, "remote-policy.mode.json"), encoding="utf-8") as f:
                note = json.load(f)
            if note.get("mode") == "enforce" or note["agents"].get(agent) == "enforce":
                return True
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
    return False


def _busy_note() -> str:
    """What to do when the machine, not the call, is why time ran out; else "".

    Twice as many waiting processes as cores: a rewritten command would time
    out as well, so do not ask for one. The agent reads this, so it says to ask
    the user, not to close things itself. Windows has no load average.
    """
    try:
        load, cores = os.getloadavg()[0], os.cpu_count() or 1
    except (AttributeError, OSError):
        return ""
    if load < 2 * cores:
        return ""
    return (f"This computer is overloaded (load {load:.0f} on {cores} cores), so the call itself is "
            "probably not the cause. Ask the user to close idle agent sessions or heavy jobs, then "
            "try it again. ")


def handle_crash(rest: List[str], crash: BaseException, data: Optional[str] = None) -> None:
    """Turn a crash into a deny when the hook enforces. Always raises SystemExit.

    ``rest`` is the argv after ``hook-dispatch`` (``--agent X --mode Y``); ``data``
    is the hook payload when the caller already read stdin, else it is read here.
    """
    global _DENIED
    if data is None:
        try:
            raw = getattr(sys.stdin, "buffer", None)
            data = raw.read().decode("utf-8-sig", errors="replace") if raw else sys.stdin.read()
        except Exception:
            data = ""
    try:
        payload = json.loads(data or "{}")
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    agent = rest[rest.index("--agent") + 1] if "--agent" in rest[:-1] else ""
    mode = rest[rest.index("--mode") + 1] if "--mode" in rest[:-1] else "observe"
    if mode != "enforce" and _org_enforces(agent):
        mode = "enforce"
    event = str(payload.get("hook_event_name") or payload.get("hookEventName")
                or payload.get("event")
                or (rest[rest.index("--event") + 1] if "--event" in rest[:-1] else "")).lower()
    tool = str(payload.get("tool_name") or payload.get("toolName") or "")
    msg = f"Prismor hook failed ({type(crash).__name__}: {crash}); "
    if (mode != "enforce" or tool in READ_ONLY_TOOLS
            or any(k in event for k in ("stop", "prompt", "preinvocation", "session", "post", "after", "notification"))):
        # Observe, a read, or not a pre-tool event: denying here would swallow
        # a prompt or loop a Stop hook ("keep going") forever.
        sys.stderr.write(msg + "this call was not screened.\n")
        if agent == "claude":
            # Exit 0 hides stderr; say it where the person sees it.
            sys.stdout.write(json.dumps({"systemMessage": msg + "this call was not screened."}) + "\n")
        elif agent == "cursor" and event in _CURSOR_PERMISSION_EVENTS:
            sys.stdout.write("{}\n")  # no opinion; failClosed counts empty output as a failure
        raise SystemExit(_pass_code(agent))
    _DENIED = True
    if not isinstance(crash, TimeoutError):
        fix = "Reinstall or upgrade prismor to fix it."
    else:
        fix = _busy_note() or "Shorten the command or payload, or raise PRISMOR_HOOK_BUDGET_MS. "
        fix += "`prismor status --perf` shows how slow recent calls were."
    reason = msg + "blocked because this hook enforces and could not decide. " + fix
    sys.stderr.write(reason + "\n")
    codex_windows = agent == "codex" and os.name == "nt"
    if agent == "copilot":
        sys.stdout.write(copilot_decision("deny", reason))
    elif agent == "qwen" or codex_windows:
        # Codex on Windows reports exit 2 as 1 through powershell; the JSON
        # deny with exit 0 is what it honors there.
        sys.stdout.write(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": reason}}) + "\n")
    elif agent in ("antigravity", "grok"):
        sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}) + "\n")
    elif agent == "cursor":
        sys.stdout.write(reason + "\n")
    raise SystemExit(0 if agent in _JSON_DENY_EXIT0 or codex_windows else 2)


def hook_budget_ms() -> int:
    """Wall-clock budget for one hook call (``PRISMOR_HOOK_BUDGET_MS``, default 8000; 0 = off)."""
    try:
        return max(int(os.environ.get("PRISMOR_HOOK_BUDGET_MS", "") or 8000), 0)
    except ValueError:
        return 8000


# When the armed watchdog fires (time.monotonic()), or None when none is armed.
_DEADLINE: Optional[float] = None
# Metadata registered by hook_dispatch so a watchdog timeout can still persist
# a hook_timings row with the partial stages completed before expiry (#1104).
_TIMING_CTX: Optional[dict] = None


def set_timing_context(
    *,
    workspace: object,
    session_id: str = "",
    ts: str = "",
    hook_event: str = "",
    agent: str = "",
    hook_t0: Optional[float] = None,
) -> None:
    """Record hook metadata for timeout-path ``hook_timings`` persistence."""
    global _TIMING_CTX
    _TIMING_CTX = {
        "workspace": workspace,
        "session_id": session_id,
        "ts": ts,
        "hook_event": hook_event,
        "agent": agent,
        "hook_t0": hook_t0,
    }


def time_left() -> Optional[float]:
    """Seconds until the watchdog fires, or None outside an armed hook.

    The semantic judge reads this so a slow verdict gives way to the heuristic
    instead of letting the watchdog refuse the call (and lose the verdict, so
    the next call in the session waited on the same judge again).
    """
    if _DEADLINE is None:
        return None
    import time
    return max(_DEADLINE - time.monotonic(), 0.0)


# Seconds the current budget was moved back by ``person_wait``.
_EXTRA = 0.0
# Set by the warm server's fork (hookd): tells the waiting client that a person
# is being asked, so it does not give up and run the call a second time.
WAITING: Optional[Callable[[float], None]] = None


# Set by the warm server's fork: True once the client hung up (the agent killed
# its hook). An in-process hook dies with the agent instead.
CALLER_GONE: Optional[Callable[[], bool]] = None


def caller_gone() -> bool:
    try:
        return CALLER_GONE is not None and CALLER_GONE()
    except Exception:
        return False


def _shift(seconds: float) -> None:
    global _DEADLINE, _EXTRA
    if _DEADLINE is None:
        return
    import time
    _EXTRA += seconds
    _DEADLINE += seconds
    if _SET_TIMER is not None:
        _SET_TIMER(max(_DEADLINE - time.monotonic(), 0.001))


@contextmanager
def person_wait(seconds: float) -> Iterator[None]:
    """Up to ``seconds`` of waiting for a person do not count as the hook's work.

    The budget (8 s by default) is there for a guard that is slow. It also cut
    off an approval wait, so PRISMOR_APPROVAL_WAIT=30 refused the call after 8 s
    with a "hook failed" message. What the person did not use is given back.
    """
    import time
    began = time.monotonic()
    _shift(seconds)
    if WAITING is not None:
        try:
            WAITING(seconds)
        except Exception:
            pass
    try:
        yield
    finally:
        _shift(-max(seconds - (time.monotonic() - began), 0.0))


class SoftDeadline(BaseException):
    """Time is up for optional work. Not an ``Exception``: the many best-effort
    ``except Exception`` blocks inside that work must not swallow it."""


# True while the armed timer should raise SoftDeadline instead of expiring.
_SOFT = False
# setitimer for the armed SIGALRM watchdog, or None (none armed, or Windows).
_SET_TIMER: Optional[Callable[[float], object]] = None


def run_until(reserve_s: float, work: Callable[[], None]) -> bool:
    """Run ``work``, but give it up once ``reserve_s`` of the budget is left.
    False when it was cut short.

    For work the verdict does not need (session analysis, the SQLite save). The
    watchdog used to fire inside it and refuse a call that was already allowed
    (#1328). ``time_left`` counts to the soft deadline inside ``work``. Calls nest.
    A function, not a context manager: the signal can land in contextlib's own
    ``__exit__``, where the block no longer catches it.
    ponytail: without SIGALRM (Windows) nothing can interrupt ``work``; the
    shorter ``time_left`` still makes it stop itself sooner.
    """
    global _DEADLINE, _SOFT
    if _DEADLINE is None:
        work()
        return True
    import time
    outer, outer_soft = _DEADLINE, _SOFT
    done = False

    def arm() -> None:
        if _SET_TIMER is not None:
            _SET_TIMER(max(_DEADLINE - time.monotonic(), 0.001))  # type: ignore[operator]
    try:
        try:
            _DEADLINE = outer - reserve_s
            _SOFT = _SET_TIMER is not None
            arm()
            work()
            done = True
        finally:
            _DEADLINE = outer  # from here a late soft timer re-arms itself (expire)
    except SoftDeadline:
        pass
    finally:
        _SOFT = outer_soft
        arm()
    return done


def _stage_note() -> str:
    """Where the time went, if perf is loaded: the stage under way when known,
    else the last one that finished (which is not the slow one)."""
    perf = sys.modules.get("prismor.runtime.perf")
    running = getattr(perf, "RUNNING", "") if perf else ""
    if running:
        return f" (during stage: {running})"
    last = getattr(perf, "LAST", "") if perf else ""
    return f" (in the stage after: {last})" if last else ""


def _record_timeout_timing(rest: List[str], data: str, ms: int, started: float) -> None:
    """Persist a partial ``hook_timings`` row when the watchdog expires (#1104).

    Best-effort and short-timeout: never prevents or delays the fail-closed exit.
    """
    try:
        from datetime import datetime, timezone
        from pathlib import Path
        import time

        ctx = _TIMING_CTX or {}
        payload = {}
        if data:
            try:
                parsed = json.loads(data)
                if isinstance(parsed, dict):
                    payload = parsed
            except ValueError:
                payload = {}
        ws = ctx.get("workspace")
        if not ws:
            ws = (rest[rest.index("--workspace") + 1] if "--workspace" in rest[:-1] else None) or (
                payload.get("cwd") or payload.get("workspace")
                or (payload.get("workspace_roots") or payload.get("workspacePaths") or [None])[0]
            )
        sid = str(ctx.get("session_id") or payload.get("session_id") or payload.get("sessionId") or "")
        if not ws or not sid:
            return
        agent = str(ctx.get("agent") or (rest[rest.index("--agent") + 1] if "--agent" in rest[:-1] else ""))
        ev = str(ctx.get("hook_event") or payload.get("hook_event_name") or payload.get("hookEventName")
                 or payload.get("event")
                 or (rest[rest.index("--event") + 1] if "--event" in rest[:-1] else ""))
        ts = str(ctx.get("ts") or "") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        t0 = ctx.get("hook_t0") if isinstance(ctx.get("hook_t0"), (int, float)) else started
        hook_ms = max(int((time.time() - t0) * 1000), ms)
        perf = sys.modules.get("prismor.runtime.perf")
        if perf is not None and hasattr(perf, "timeout_snapshot"):
            detail = perf.timeout_snapshot(budget_ms=ms)
        else:
            detail = {"stages": {}, "degraded": ["timeout"], "timed_out": True, "budget_ms": ms}
        store = sys.modules.get("prismor.runtime.store")
        if store is None:
            from prismor.runtime import store  # lazy: broken installs fall into except below
        store.record_hook_timing(Path(ws), sid, ts, ev, hook_ms, agent=agent, detail=detail, timeout=0.2)
    except BaseException:
        pass


#: How much of a timed-out call is scrubbed, and how much of that is kept. The
#: call may be huge (that can be why it timed out) and the handler has 0.5 s. The
#: cut to _CALL_KEEP comes after scrubbing, so a secret on it is not left half
#: readable; `_call_window` sees to a secret on the first cut.
_CALL_WINDOW = 8000
_CALL_KEEP = 2000


def _call_window(text: str) -> str:
    """The start of ``text``, cut between words so no value is left in half,
    and without key blocks, which can run past the cut."""
    if len(text) > _CALL_WINDOW:
        text = text[:_CALL_WINDOW]
        text = text[:max(text.rfind(" "), text.rfind("\n"), 0)]
    from prismor.runtime.cloaking.patterns import mask_private_keys
    return mask_private_keys(text)


def _timed_out_call(payload: dict) -> dict:
    """``{"command"|"path"|"url": text}`` of the call that timed out, or ``{}``."""
    inp = payload.get("tool_input") or payload.get("toolInput")
    if isinstance(inp, dict):
        for src, dst in (("command", "command"), ("file_path", "path"), ("path", "path"), ("url", "url")):
            if isinstance(inp.get(src), str) and inp[src].strip():
                return {dst: inp[src]}
    return {}


def _full_timeout_record(finding: dict, event: dict, extra: dict, ws: str) -> Optional[dict]:
    """The record with the call's text, for an org on full capture. ``None``
    unless every masking step the normal upload applies is available."""
    from pathlib import Path
    from prismor.runtime.cloaking.patterns import all_patterns
    from prismor.runtime.enterprise import telemetry
    from prismor.runtime.redaction import mask_pii

    def mask(value: str) -> str:
        return mask_pii(value, Path(ws))

    mask("")  # raises when the policy cannot be read
    rec = telemetry.build_record(finding, event, extra, full_capture=True,
                                 scrub_patterns=all_patterns(), mask=mask)
    for key, value in (rec.get("detail") or {}).items():
        if isinstance(value, str):
            rec["detail"][key] = value[:_CALL_KEEP]
    return rec


def _record_timeout_evidence(rest: List[str], data: str, ms: int, denied: bool) -> None:
    """Leave a trail record and a telemetry event for a timed-out call; until
    now a fail-closed deny left only a ``hook_timings`` row, so RCA saw nothing.

    Runs in a thread joined for at most 0.5 s: the expiry can land while this
    process holds the trail or chain lock, and a nested flock would hang the
    exit. The event is spooled, not sent: the next hook call uploads it.
    """
    import threading

    def work() -> None:
        try:
            from pathlib import Path
            try:
                payload = json.loads(data or "{}")
            except ValueError:
                payload = {}
            payload = payload if isinstance(payload, dict) else {}
            ctx = _TIMING_CTX or {}

            def flag(name: str) -> str:
                return rest[rest.index(name) + 1] if name in rest[:-1] else ""
            agent = str(ctx.get("agent") or flag("--agent"))
            sid = str(ctx.get("session_id") or payload.get("session_id") or payload.get("sessionId") or "")
            ws = str(ctx.get("workspace") or flag("--workspace") or payload.get("cwd") or os.getcwd())
            mode = "enforce" if denied else "observe"
            finding = {"ruleId": "hook-timeout", "category": "agent-control", "severity": "high",
                       "mode": mode, "action": "block" if denied else "warn",
                       "title": f"Hook exceeded its {ms} ms time budget"}
            event = {"type": "hook_timeout",
                     "agent_event": str(ctx.get("hook_event") or payload.get("hook_event_name")
                                        or payload.get("hookEventName") or flag("--event")),
                     "metadata": {"tool_name": str(payload.get("tool_name") or payload.get("toolName") or "")}}
            from prismor.runtime.enterprise import audit_trail, identity, telemetry
            # The call's id folds this row into the call's others (a second hook, a rerun).
            event["metadata"].update({k: payload[k] for k in telemetry._TOOL_USE_ID_KEYS if payload.get(k)})
            call = _timed_out_call(payload)
            shown = {**event, **{k: _call_window(v) for k, v in call.items()}}
            audit_trail.append_action_record(event=shown, findings=[finding], blocking=finding if denied else None,
                                             workspace=Path(ws), agent=agent, session_id=sid, mode=mode)
            ident = identity.load_identity()
            if not ident:
                return
            from prismor.runtime.enterprise import capture, remote_policy, telemetry_spool
            from prismor.runtime.sinks import _seal
            extra = {"session_id": sid or None, "device_id": ident.get("device_id"),
                     "agent": agent, "mode": mode, "workspace": ws}
            # Redacted: a hash of the whole call, none of its text.
            rec = telemetry.build_record(finding, {**event, **call}, extra)
            telemetry.assert_redacted(rec)
            if call and remote_policy.current_full_capture():
                full: List[dict] = []

                def with_text() -> None:
                    try:
                        full.append(_full_timeout_record(finding, shown, extra, ws) or {})
                    except BaseException:
                        pass
                # Its own short wait: the row without the text beats no row.
                sub = threading.Thread(target=with_text, daemon=True)
                sub.start()
                sub.join(0.25)
                if full and full[0]:
                    rec = {**full[0], "call_hash": rec["call_hash"]}
            if capture.enabled():  # the decision fields ride only with extended capture
                rec.update(capture.record_fields({
                    "decision": "blocked" if denied else "flagged", "decided_by": "policy",
                    "decision_basis": "timeout", "decision_rule_id": "hook-timeout"}))
            _seal(rec)
            telemetry_spool.append([rec])
        except BaseException:
            pass

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(0.5)


# Set by the warm server's fork (hookd): sends a timeout's answer to the waiting
# client, which otherwise runs the whole call again. That includes "not
# screened", as a hook with no server would end. The trade: a second run that
# finished could still have masked a credential in a tool's output, or refused
# a read or a prompt that this lets through.
ANSWER: Optional[Callable[[int], None]] = None

# The least a second run gets. With the server's budget + 2 s that stays under
# the 15 s some agents give a hook.
_RERUN_MIN_MS = 4000

# True once handle_crash refused the call. The exit code does not say: 0 is a
# pass for Claude and a deny for Copilot.
_DENIED = False

_HOLD = 0
_DEFERRED: Optional[Callable[[], None]] = None


@contextmanager
def hold_expiry() -> Iterator[None]:
    """Let a short write finish before the watchdog exits the process.

    The audit trail advances its chain head and then appends the record; an
    ``os._exit`` between the two left a permanent seq gap that ``trail
    verify`` reports as possible deletion. An expiry inside this block waits
    for the block to end. ponytail: plain counter, the timer-thread path
    (Windows) can still race it; the block is two small file writes.
    """
    global _HOLD, _DEFERRED
    _HOLD += 1
    try:
        yield
    finally:
        _HOLD -= 1
        if not _HOLD and _DEFERRED is not None:
            fire, _DEFERRED = _DEFERRED, None
            fire()


def arm_watchdog(rest: List[str], data: Optional[str]):
    """Make the hook answer inside its budget; returns a ``disarm()`` callable.

    A hook that outlives the agent's own timeout is killed, and most agents then
    run the tool, so a payload that makes the guard slow would switch it off.
    On expiry the hook gives the same answer as a crash: deny when it enforces a
    pre-tool call, not-screened (see ``_pass_code``) otherwise.

    POSIX uses SIGALRM (it also interrupts a long regex, which a thread cannot:
    ``re`` holds the GIL). Elsewhere a daemon timer thread fires, which covers
    Python-level loops only; a regex stuck in C on Windows is bounded by
    ``payload_bounds`` instead.
    """
    global _DEADLINE, _TIMING_CTX, _SET_TIMER, _SOFT, _EXTRA
    _EXTRA = 0.0
    ms = hook_budget_ms()
    if not ms:
        return lambda: None
    import time
    try:
        started = float(os.environ.get("PRISMOR_HOOK_T0") or 0) or time.time()
    except ValueError:
        started = time.time()
    limit_s = ms / 1000.0
    if getattr(sys.modules.get("prismor.runtime.hookd"), "SENT", False):
        # The warm server had this call and gave no answer: what it used up
        # counts, or the person waits two full budgets (#1328).
        limit_s = min(limit_s, max(limit_s - (time.time() - started), _RERUN_MIN_MS / 1000.0))
    hard = _DEADLINE = time.monotonic() + limit_s
    _SOFT = False
    _TIMING_CTX = None
    state = {"live": True}

    def expire(*_args) -> None:
        global _DEFERRED, _SOFT
        if not state["live"]:
            return
        if _HOLD:
            _DEFERRED = expire
            return
        left = (_DEADLINE or 0) - time.monotonic()
        if _SET_TIMER is not None and left > 0.005:
            _SET_TIMER(left)  # a soft timer that fired as its block ended
            return
        if _SOFT:
            _SOFT = False
            if _SET_TIMER is not None:
                # The timer fires once: if something in the work swallows this,
                # the real deadline must still come.
                _SET_TIMER(max(hard + _EXTRA - time.monotonic(), 0.001))
            perf = sys.modules.get("prismor.runtime.perf")
            if perf is not None:
                perf.CUTS = getattr(perf, "CUTS", 0) + 1  # the rule under way is not at fault
            raise SoftDeadline()
        state["live"] = False
        code: object = 1
        try:
            handle_crash(rest, TimeoutError(f"hook exceeded its {ms} ms time budget{_stage_note()}"), data or "")
        except SystemExit as exc:
            code = exc.code
        except BaseException:
            pass
        # Deny reaches the host first; the timing row is best-effort after it.
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        if ANSWER is not None:
            try:
                ANSWER(code if isinstance(code, int) else 1)
            except Exception:
                pass
        _record_timeout_timing(rest, data or "", ms, started)
        _record_timeout_evidence(rest, data or "", ms, denied=_DENIED)
        os._exit(code if isinstance(code, int) else 1)

    try:
        import signal
        signal.signal(signal.SIGALRM, expire)
        signal.setitimer(signal.ITIMER_REAL, limit_s)
        _SET_TIMER = functools.partial(signal.setitimer, signal.ITIMER_REAL)

        def disarm() -> None:
            global _DEADLINE, _TIMING_CTX, _SET_TIMER
            state["live"] = False
            _DEADLINE = None
            _SET_TIMER = None
            _TIMING_CTX = None
            signal.setitimer(signal.ITIMER_REAL, 0)
        return disarm
    except (ImportError, AttributeError, ValueError, OSError):
        pass  # no SIGALRM (Windows) or not the main thread
    import threading

    def fire() -> None:
        # person_wait may have moved the deadline while this timer slept.
        while state["live"] and (left := (_DEADLINE or 0) - time.monotonic()) > 0.005:
            time.sleep(left)
        expire()
    timer = threading.Timer(limit_s, fire)
    timer.daemon = True
    timer.start()

    def disarm_thread() -> None:
        global _DEADLINE, _TIMING_CTX
        state["live"] = False
        _DEADLINE = None
        _TIMING_CTX = None
        timer.cancel()
    return disarm_thread
