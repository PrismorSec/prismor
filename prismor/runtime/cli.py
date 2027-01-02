#!/usr/bin/env python3
"""Prismor CLI — local session-security utility for AI coding agents.

Commands:
  check         Quick pre-check a command or file path against policy rules
  scan          Scan all MCP servers and skills for security risks
  deps          Check workspace dependencies against threat feed
  feed          Show the advisory feed's date and source
  feed update   Download the latest signed advisory feed now
  audit         Full security posture check across all Prismor subsystems
  audit --fix   Auto-remediate fixable issues
  audit judge   LLM judge reviews a sample of ALLOWED tool calls after the fact
  status        One-shot health check for this workspace (--all for every workspace)
  rate status   Read per-identity rolling-minute usage and retry timing (--json)
  doctor        Health-check every runtime subsystem (hooks, policy, signature, enrollment, sink, chain); --json for scripts
  analyze       Analyze a JSONL session file
  analyze-history Replay on-disk agent transcripts through the live policy engine
  sessions      List stored sessions
  session       Show a specific session
  install-hooks Install IDE hooks for real-time monitoring
  uninstall-hooks Uninstall IDE hooks
  hook-dispatch Internal: called by IDE hooks (not for direct use)
  dashboard     Open the Prismor web dashboard (local server + browser)
  query SQL     Read-only SQL over the local session store (redacted output)
  docs [NAME]   Print a bundled doc page (or list them)
  enroll TOKEN  Enroll this machine into a Prismor org (central observability + policy)
  enroll-status Show this machine's enrollment status
  logout        Un-enroll this machine (remove device identity + cached remote policy)
  policy init   Generate a starter policy.yaml for your project
  policy validate  Validate a policy.yaml file
  mode list     List the governance modes (dev-safe, trusted-workspace, regulated-airgap, guarded)
  mode explain ID  Risk/reward preview for a mode — including what it does NOT stop
  mode apply ID    Compile a whole security posture into .prismor/policy.yaml
  mode show     Which mode this workspace runs, and whether it has drifted
  sweep         Scan AI tool configs for leaked secrets
  sweep --redact  Redact secrets and save to encrypted vault
  sweep --clean   Delete residue files (passphrase required)
  sweep --restore Restore secrets from vault
  cloak install   Install secret-cloaking hooks (Claude Code)
  cloak uninstall Remove cloaking hooks
  cloak add NAME  Register a real secret under a placeholder name
  cloak add --env-file .env  Register every .env entry as its own placeholder
  cloak list      List registered placeholder names (never values)
  cloak remove NAME  Delete a registered secret
  cloak status    Show whether cloaking hooks are installed
  cloak pattern   Manage secret-detection regexes (list/add/remove)
  setup           Interactive onboarding wizard (4-step TUI) — pick mode, select agents, enable cloaking, choose scope
  setup --non-interactive  Scripted install via flags or env vars (PRISMOR_MODE, PRISMOR_CLOAK)
  iam list        List all defined agent identities
  iam init        Create a starter iam.yaml config (~/.prismor/iam.yaml)
  iam init --scope project  Create per-project .prismor/iam.yaml
  iam show NAME   Show permission profile for an agent identity
  iam check NAME --type command --value "rm -rf /"  Test an action against a profile
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import contextlib
import io
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

if __package__ in {None, ""}:
    # Run as a standalone script (prismor/runtime/cli.py): put the repo root
    # (three levels up: cli.py -> runtime -> prismor -> root) at the front of
    # sys.path so the `prismor` namespace resolves to this checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from prismor.runtime import __version__

# Wall-clock start of this hook process, for the per-call hook time the
# dashboard shows. The dispatch shim stamps PRISMOR_HOOK_T0 before importing
# anything; an older shim leaves it unset and the count starts at this import.
try:
    _HOOK_T0 = float(os.environ.get("PRISMOR_HOOK_T0") or 0) or time.time()
except ValueError:
    _HOOK_T0 = time.time()

# ── Dependency check ────────────────────────────────────────────────
# PyYAML is required for the policy engine to load any rules.
# Without it, all security checks silently pass — a total bypass.
try:
    import yaml as _yaml_check  # noqa: F401
except ImportError:
    sys.stderr.write(
        "\n"
        "ERROR: PyYAML is required but not installed.\n"
        "  Prismor cannot load any policy rules without it.\n"
        "\n"
        "  Install with:  pip3 install pyyaml\n"
        "           or:   apt-get install python3-yaml\n"
        "\n"
    )
    sys.exit(1)

from prismor.runtime.analysis import (  # noqa: F401  (re-exported: callers import these from cli)
    SEVERITY_WEIGHT, _SECRET_PATTERNS, analyze_events, analyze_session_incremental, severity_breakdown,
)
from prismor.runtime.feed import load_feed, match_advisories
from prismor.runtime.hooks import _SUPPORTED_AGENTS, HookConfigError, install_hooks, normalize_payload, uninstall_hooks
from prismor.runtime.policy_engine import PolicyEngine, drop_post_twin_findings, validate_policy
from prismor.runtime import hook_dispatch as _hook_dispatch
from prismor.runtime.hook_dispatch import (  # noqa: F401  (re-exported: callers import these from cli)
    _CURSOR_ASK_EVENTS, _HOOK_CLAIM_WINDOW_S, _MEMORY_POISONING_NOTICE, _SIBLING_EVENT_WAIT_S,
    _block_header, _claim_hook_call, _cursor_decision, _cursor_deny_text, _git_root_or_self, _global_hook_yields,
    _hook_claim_path, _hook_deny, _memory_notices, _pending_memory_notice_path,
    _prompt_secret_notice, _share_console_events, _shown_evidence,
)
from prismor.runtime.tui_format import (  # noqa: F401
    _RED, _YELLOW, _GREEN, _CYAN, _DIM, _BOLD, _NC, _color, mark, safe_text,
)
from prismor.runtime.store import (
    get_session,
    infer_default_workspace,
    list_registered_workspaces,
    list_sessions,
    register_workspace,
)


def _spool_status_line(pending: int, failures: int, verified: Dict[str, Any]) -> str:
    """What `enroll-status` says about spooled telemetry. Events sit in the
    spool between batch uploads too, so "unreachable" is only claimed when an
    upload actually failed or verification could not reach the control plane."""
    if failures or "unreachable" in str(verified.get("error", "")):
        return f"{pending} event(s) spooled for upload (control plane unreachable, retrying)"
    return f"{pending} event(s) queued for the next upload"


def _offer_post_enroll_install(workspace: Path) -> None:
    """After a successful enroll, offer to guard the WHOLE MACHINE — not just the
    current project. Enrollment means the device is managed, so the hooks go in
    at GLOBAL scope (``~/.claude/settings.json`` etc.), covering every workspace
    the user opens; otherwise an agent trivially escapes governance by working in
    an un-hooked directory. Enforcement is governed by the signed policy from
    here on (see the enrolled-device mode authority in runtime.evaluate_tool_call),
    so we install with the safe local default (observe) and the org controls
    observe/enforce from the console — no further local change. Non-interactive
    contexts (scripts/CI) just get the next-step hint, never a prompt."""
    from prismor.runtime import system_install as _sys
    if _sys.is_system_managed():
        # The machine-wide hooks already cover every user. And an MDM install
        # runs here with no person attached: a prompt would wait forever.
        print("\nThis machine's system install already screens every user's agents.")
        return
    try:
        from prismor.runtime.setup_wizard import _detect_agents, run_non_interactive
    except Exception:
        return
    # Every detected agent, OpenClaw and Hermes included: their plugins need an
    # extra step only at project scope, and this install is global.
    det = _detect_agents(workspace)
    agents = [n for n, ok in det.items() if ok]
    if not agents:
        print("\nNext, guard this machine's agents:  prismor setup --scope global")
        return
    label = ", ".join(agents)
    if not sys.stdin.isatty():
        print(f"\nNext, guard {label} across every project:  prismor setup --scope global")
        return
    # Defaults to No: Enter must not turn a workspace-scoped setup into a
    # machine-wide one. Widening the scope is an explicit "y".
    try:
        resp = input(
            f"\nGuard this machine — install Prismor into {label} for ALL projects? [y/N] "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nSkipped. Guard the machine later with:  prismor setup --scope global")
        return
    if resp in ("y", "yes"):
        # Global scope so every workspace on this machine is screened — an
        # enrolled device shouldn't have unguarded directories.
        run_non_interactive(workspace, mode="observe", agents=agents, scope="global")
        print("This machine is guarded across every project. The org policy now "
              "governs observe/enforce for the device — change it in the console, "
              "no local edits needed.")
    else:
        print("Skipped. Guard the machine later with:  prismor setup --scope global")


def _run_skills(args) -> None:
    """Dispatch ``prismor skills {audit,approve}``."""
    from prismor.runtime.skills_audit import audit_skills, approve_skill, format_audit

    workspace = Path(args.workspace).resolve() if getattr(args, "workspace", None) else Path.cwd()
    sub = getattr(args, "skills_subcommand", None) or "audit"
    if sub == "approve":
        from prismor.runtime.skills_audit import resolve_skill
        try:
            target = resolve_skill(workspace, args.file)
            # After the lookup, so a typo is an error, not a password prompt.
            _confirm_person(f"prismor skills approve {args.file}", f"approve skill {args.file}",
                            show=lambda: _skill_shown(workspace, target))
            entry = approve_skill(workspace, target)
        except OSError as exc:
            print(mark("err", f"prismor skills approve: {exc}", sys.stderr), file=sys.stderr)
            raise SystemExit(1)
        print(mark("ok", f"approved: {target} — baseline {entry['sha256'][:12]}…"))
        return
    rows = audit_skills(workspace, record=True)
    if getattr(args, "json", False):
        print(json.dumps(rows, indent=2))
    else:
        print(format_audit(rows))
    if any(r["status"] in ("changed", "new") or r["findings"] for r in rows):
        raise SystemExit(1)


def _run_extensions(args) -> None:
    """Dispatch ``prismor extensions {list,why,approve,report,wrap-hooks,unwrap-hooks}``."""
    from prismor.runtime import extensions as ext

    workspace = Path(args.workspace).resolve() if getattr(args, "workspace", None) else Path.cwd()
    sub = getattr(args, "extensions_subcommand", None) or "list"
    as_json = getattr(args, "json", False)
    if sub == "approve":
        _confirm_person(f"prismor extensions approve {args.ref}", f"approve extension {args.ref}",
                        show=lambda: _extensions_shown(workspace, args.ref))
        for eid in ext.approve(workspace, args.ref)["approved"]:
            print(mark("ok", f"approved: {eid}"))
    elif sub == "why":
        info = ext.why(workspace, args.ref)
        if as_json:
            print(json.dumps(info, indent=2))
            return
        print(f"{info['kind']} {info['name']}  [{info['status']}]")
        for label, key in (("origin", "origin"), ("path", "path"), ("installed by", "installed_by"),
                           ("can", "capabilities"), ("hosts", "hosts"), ("contains", "children")):
            if info.get(key):
                v = info[key]
                print(f"  {label}: {', '.join(v) if isinstance(v, list) else v}")
        for when, text in info.get("commands") or ():
            print(f"  {when}: {json.dumps(text)}")
        for inv in info["invocations"][-5:]:
            print(f"  invoked: session {inv['session']} at {inv['ts']}")
        for url, ref in info["remote_refs"].items():
            changed = f", changed {ref['last_changed']}" if ref.get("last_changed") else ""
            print(f"  fetched: {url}  sha256 {ref['sha256'][:12]} ({ref['bytes']} bytes{changed})")
    elif sub == "report":
        ok = ext.send_report(workspace, timeout=15, force=True)
        print("reported to the console" if ok else "not reported (device not enrolled, revoked, or console unreachable)")
        if not ok:
            raise SystemExit(1)
    elif sub in ("wrap-hooks", "unwrap-hooks"):
        touched = (ext.wrap_hooks if sub == "wrap-hooks" else ext.unwrap_hooks)(workspace)
        print("\n".join(f"rewrote: {t}" for t in touched) or "nothing to change")
        if sub == "wrap-hooks" and touched:
            print("A plugin update restores its own hooks.json. Set PRISMOR_WRAP_HOOKS=1 to re-apply at every session start.")
    else:
        rows = ext.sync(workspace)
        if getattr(args, "kind", None):
            rows = [r for r in rows if r["kind"] == args.kind]
        print(json.dumps(rows, indent=2) if as_json else ext.format_rows(rows))
        if any(r["status"] in ("new", "changed") for r in rows):
            raise SystemExit(1)


def _run_memory(args) -> None:
    """Dispatch ``prismor memory {status,trust,verify,scan,approve,sign,unsign}``."""
    from prismor.runtime.memory_guard import (
        approve_memory_file,
        trust_memory_file,
        sign_memory_file,
        unsign_memory_file,
        format_trust_status,
    )

    workspace = Path(args.workspace).resolve() if getattr(args, "workspace", None) else Path.cwd()
    sub = getattr(args, "memory_subcommand", None)

    if sub == "status":
        print(format_trust_status(workspace))
        return

    if sub in ("trust", "approve", "sign", "unsign"):
        # Re-baselining is how a poisoned instruction file would be made to look clean.
        _confirm_person(f"prismor memory {sub} {args.file}", f"{sub} {args.file}",
                        show=lambda: _memory_shown(workspace, Path(args.file)))

    if sub in ("trust", "approve"):
        file_path = Path(args.file)
        if sub == "trust":
            trust_memory_file(file_path, workspace)
            print(mark("ok", f"trusted: {file_path} — baseline recorded"))
        else:
            approve_memory_file(file_path, workspace)
            print(mark("ok", f"approved: {file_path} — baseline updated"))
        return

    if sub == "verify":
        from prismor.runtime.memory_guard import verify_memory_files
        file_path = Path(args.file)
        if not file_path.is_file():
            print(f"prismor memory verify: no such file: {file_path}", file=sys.stderr)
            raise SystemExit(1)
        # Read-only: never records a baseline (use `memory trust` for that).
        findings = verify_memory_files([{"path": str(file_path)}], workspace, record=False)
        if findings:
            for f in findings:
                print(f"[{f['severity']}] {f['title']}")
                print(f"  origin: {f.get('evidence', {}).get('origin', '?')}")
            raise SystemExit(1)
        print(f"clean: {file_path} — hash matches trust baseline")
        return

    if sub == "scan":
        from prismor.runtime.policy_engine import PolicyEngine
        from prismor.runtime.memory_guard import scan_memory_text
        from prismor.runtime.winutil import read_text_file
        engine = PolicyEngine()
        errors = 0
        for fpath in args.file:
            try:
                findings = scan_memory_text(engine, str(fpath), read_text_file(fpath))
                if findings:
                    print(f"\n{fpath}:")
                    for f in findings:
                        print(f"  [{f['severity']}] {f['title']}")
                else:
                    print(f"\n{fpath}: clean")
            except Exception as e:
                errors += 1
                print(f"{fpath}: error — {e}")
        if errors:
            raise SystemExit(1)
        return

    if sub == "sign":
        if not os.environ.get("PRISMOR_MEMORY_SIGNED_MODE", "").lower() in ("1", "true", "yes"):
            sys.stderr.write("prismor memory sign: PRISMOR_MEMORY_SIGNED_MODE=1 not set\n")
            raise SystemExit(1)
        sign_memory_file(Path(args.file), Path(args.key), workspace)
        print(f"signed: {args.file}")
        return

    if sub == "unsign":
        unsign_memory_file(Path(args.file), workspace)
        print(f"unsigned: {args.file}")
        return

    print("Usage: prismor memory {status|trust|verify|scan|approve|sign|unsign}")
    raise SystemExit(2)


def _strip_workspace(argv: List[str]) -> tuple:
    """(argv without any --workspace pairs, the tokens that were removed)."""
    keep: List[str] = []
    removed: List[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            keep += argv[i:]   # a command after `--` is someone else's argv
            break
        if tok.startswith("--workspace="):
            removed.append(tok); i += 1; continue
        if tok == "--workspace" and i + 1 < len(argv):
            removed += argv[i:i + 2]; i += 2; continue
        keep.append(tok); i += 1
    return keep, removed


def _parse_with_workspace_anywhere(parser: argparse.ArgumentParser, argv: List[str]) -> argparse.Namespace:
    """parse_args, but `--workspace X` is accepted after any subcommand.

    main() resolves --workspace for every command, yet only some subparsers
    declare it, so `prismor sandbox status --workspace X` died with the whole
    top-level usage while `prismor sandbox on --workspace X` worked. When the
    only arguments argparse cannot place are --workspace pairs (or a value a
    catch-all positional took from one), drop the pairs; main() reads the
    value from argv afterwards.
    """
    args, extra = parser.parse_known_args(argv)
    if not extra:
        return args
    keep, removed = _strip_workspace(argv)
    if removed and all(t in removed for t in extra):
        return parser.parse_args(keep)
    return parser.parse_args(argv)   # the usual error for anything else

def main(argv: Optional[List[str]] = None) -> Any:
    _argv = sys.argv[1:] if argv is None else argv
    parser = _hook_dispatch_parser() if _argv[:1] == ["hook-dispatch"] else build_parser()
    args = _parse_with_workspace_anywhere(parser, list(_argv))
    # `--scope user` and `--scope global` are the same thing (hooks in $HOME);
    # both spellings are accepted everywhere so users need not remember which
    # command uses which. Setup/iam speak 'global', install-hooks/cloak 'user'.
    if getattr(args, 'scope', None) == 'user' and args.command in ('setup', 'iam'):
        args.scope = 'global'
    elif getattr(args, 'scope', None) == 'global' and args.command in ('install-hooks', 'uninstall-hooks', 'cloak'):
        args.scope = 'user'

    if args.command is None:
        parser.print_help()
        return

    repo_root = Path(__file__).resolve().parent.parent.parent

    # Resolve workspace: explicit --workspace flag (at any position) wins,
    # then PRISMOR_WORKSPACE env var, then inferred from cwd.
    # argparse subparsers that also declare --workspace clobber the top-level
    # value with None when the flag isn't repeated on the subcommand — so we
    # fall back to a manual scan of argv to recover the original value.
    ws_value = getattr(args, "workspace", None)
    if not ws_value:
        scan_argv = argv if argv is not None else sys.argv[1:]
        for i, tok in enumerate(scan_argv):
            if tok == "--workspace" and i + 1 < len(scan_argv):
                ws_value = scan_argv[i + 1]
                break
            if tok.startswith("--workspace="):
                ws_value = tok.split("=", 1)[1]
                break
    if not ws_value:
        ws_value = os.environ.get("PRISMOR_WORKSPACE")
    if ws_value:
        workspace = Path(ws_value).resolve()
    else:
        # os.getcwd() itself can fail — the shell's current directory was
        # deleted or is unreadable (a removed temp/worktree dir, a permission
        # change). That must not crash the CLI with a traceback; fall back to
        # $HOME and tell the user how to be explicit.
        try:
            _cwd = Path.cwd()
        except (FileNotFoundError, PermissionError, OSError):
            _cwd = Path.home()
            sys.stderr.write(
                "[prismor] current directory is unavailable (deleted or "
                "unreadable); using your home directory. Pass --workspace "
                "<dir> or set PRISMOR_WORKSPACE to choose explicitly.\n")
        workspace = infer_default_workspace(_cwd)

    if args.command == "audit" and getattr(args, "target", None) == "judge":
        return _cmd_audit_judge(args=args, parser=parser, workspace=workspace, repo_root=repo_root, ws_value=ws_value)
    if args.command == "sessions" and getattr(args, "shared", False):
        return _cmd_sessions_shared(args=args, parser=parser, workspace=workspace, repo_root=repo_root, ws_value=ws_value)
    handler = _COMMANDS.get(args.command)
    if handler is None:
        raise SystemExit(f"Unsupported command: {args.command}")
    return handler(args=args, parser=parser, workspace=workspace, repo_root=repo_root, ws_value=ws_value)


# ── eval-server: HTTP evaluation endpoint for non-Python adapters ────
def _cmd_eval_server(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.eval_server import run_eval_server
    from pathlib import Path as _Path
    run_eval_server(
        host=args.host,
        port=args.port,
        workspace=_Path(args.workspace) if getattr(args, "workspace", None) else None,
        api_key=getattr(args, "api_key", None),
        identity=_identity_from_args(args),
    )
    return


# ── copilot-studio: setup values + in-process check ──────────────────
def _cmd_copilot_studio(args: argparse.Namespace, parser: argparse.ArgumentParser, **_: Any) -> Any:
    from pathlib import Path as _Path
    from prismor.runtime import copilot_studio_cli as _csc
    sub = getattr(args, "cs_command", None)
    if sub == "setup":
        sys.exit(_csc.cmd_setup(args.tenant, args.endpoint, args.app_id or "", bool(args.json)))
    if sub == "test":
        sys.exit(_csc.cmd_test(list(args.sample or []),
                               _Path(args.workspace) if args.workspace else None,
                               args.user_messages, bool(args.json)))
    parser.parse_args(["copilot-studio", "--help"])
    return


# ── chatgpt-logs: screen ChatGPT conversations from the compliance logs ──
def _cmd_chatgpt_logs(args: argparse.Namespace, parser: argparse.ArgumentParser, **_: Any) -> Any:
    from prismor.runtime import chatgpt_logs as _cgl
    if getattr(args, "cgl_command", None) == "sync":
        sys.exit(_cgl.cmd_sync(args.workspace_id, args.workspace, args.since_hours, args.api_base))
    parser.parse_args(["chatgpt-logs", "--help"])
    return


# ── proxy mint: a key that works for one task ───────────────────────
# `proxy`'s trailing positional is the warp command (REMAINDER), so `mint` is
# read off it and its own flags are parsed here.
def _cmd_proxy_mint(args: argparse.Namespace, rest: List[str]) -> Any:
    from datetime import datetime as _dt, timezone as _tz
    from pathlib import Path as _Path
    from prismor.runtime.proxy import default_config_path, mint_task_key
    mp = argparse.ArgumentParser(prog="prismor proxy mint")
    mp.add_argument("--config", default=None, help="proxy.json to add the key to")
    mp.add_argument("--task", required=True, help="task id the key is for")
    mp.add_argument("--ttl", default="8h", help="how long the key lives (90, 30m, 2h, 1d; default 8h)")
    mp.add_argument("--max-usd", dest="max_usd", type=float, default=None,
                    help="stop accepting the key once it has spent this much")
    mp.add_argument("--subject", default="", help="subject on the key (default task:<id>)")
    mp.add_argument("--upstream", default="", help="proxy.json upstream the key routes to")
    m = mp.parse_args(rest)
    try:
        key, entry = mint_task_key(
            _Path(m.config or args.config) if (m.config or getattr(args, "config", None)) else default_config_path(),
            m.task, m.ttl, m.max_usd, m.subject, m.upstream)
    except (ValueError, OSError) as exc:
        print(f"prismor proxy mint: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"task {m.task}: key valid until "
          f"{_dt.fromtimestamp(entry['expires'], _tz.utc).strftime('%Y-%m-%d %H:%M UTC')}"
          + (f", budget ${entry['max_usd']:.2f}" if "max_usd" in entry else ""), file=sys.stderr)
    print(key)


# ── proxy: the LLM lane ──────────────────────────────────────────────
#: The parser's defaults, to tell which options were given.
_PROXY_DEFAULTS = {"port": 7080, "host": "127.0.0.1", "mode": None, "config": None,
                   "session_id": "", "agent_name": "", "judge": "", "judge_budget_ms": 0, "lock_network": False}


def _cmd_proxy(args: argparse.Namespace, **_: Any) -> Any:
    from pathlib import Path as _Path
    warp_cmd = [a for a in (getattr(args, "warp_command", None) or [])]
    if warp_cmd and warp_cmd[0] == "mint":
        return _cmd_proxy_mint(args, warp_cmd[1:])
    if warp_cmd and warp_cmd[0] in ("connect", "disconnect", "status"):
        from prismor.runtime.proxy_connect import main as _connect
        # These words take their own options; one written before them belongs to
        # running a proxy and would be dropped without a word.
        early = [f"--{k.replace('_', '-')}" for k, v in _PROXY_DEFAULTS.items() if getattr(args, k, v) != v]
        if early:
            sys.exit(f"prismor proxy: {', '.join(early)} does nothing before `{warp_cmd[0]}`. Options go after "
                     f"it: prismor proxy {' '.join(warp_cmd)}"
                     + (f" --mode {args.mode}" if args.mode and warp_cmd[0] == "connect" else ""))
        sys.exit(_connect(warp_cmd))
    args.mode = args.mode or "observe"
    if warp_cmd and warp_cmd[0] == "--":
        warp_cmd = warp_cmd[1:]
    if warp_cmd:
        # `prismor proxy -- <agent>`: run the agent behind the proxy with no
        # base URL, so first-party gates stay on (warp.py).
        from prismor.runtime.warp import run_warp
        sys.exit(run_warp(
            warp_cmd, mode=args.mode,
            workspace=_Path(args.workspace) if getattr(args, "workspace", None) else None,
            config_path=_Path(args.config) if getattr(args, "config", None) else None,
            session_id=getattr(args, "session_id", "") or "",
            agent_name=getattr(args, "agent_name", "") or "",
            judge=getattr(args, "judge", "") or "",
            judge_budget_ms=int(getattr(args, "judge_budget_ms", 0) or 0),
            lock=bool(getattr(args, "lock_network", False))))
    if getattr(args, "lock_network", False):
        sys.exit("--lock-network needs a command: prismor proxy --lock-network -- <agent>")
    from prismor.runtime.proxy import run_proxy
    run_proxy(
        host=args.host,
        port=args.port,
        mode=args.mode,
        workspace=_Path(args.workspace) if getattr(args, "workspace", None) else None,
        config_path=_Path(args.config) if getattr(args, "config", None) else None,
        session_id=getattr(args, "session_id", "") or "",
        agent_name=getattr(args, "agent_name", "") or "",
        judge_budget_ms=int(getattr(args, "judge_budget_ms", 0) or 0),
        judge=getattr(args, "judge", "") or "",
    )
    return


# ── inference-hook: Claude Inference Hooks AI-security server + tools ──
# `inference-hook-server` is the pre-1.40 spelling, kept as an alias.
def _cmd_inference_hook(args: argparse.Namespace, parser: argparse.ArgumentParser, **_: Any) -> Any:
    from pathlib import Path as _Path
    # Only the legacy alias means "serve" with no subcommand; bare
    # `inference-hook` has no serve flags, so it prints help instead.
    sub = getattr(args, "ih_command", None) or ("serve" if args.command == "inference-hook-server" else None)
    if sub == "serve":
        from prismor.runtime.inference_hook_server import run_inference_hook_server
        run_inference_hook_server(
            host=args.host,
            port=args.port,
            workspace=_Path(args.workspace) if getattr(args, "workspace", None) else None,
            api_key=getattr(args, "api_key", None),
            config_path=_Path(args.config) if getattr(args, "config", None) else None,
            signing_secret=getattr(args, "signing_secret", None),
            previous_signing_secret=getattr(args, "previous_signing_secret", None),
            allow_unsigned=bool(getattr(args, "allow_unsigned", False)),
            fail_open=bool(getattr(args, "fail_open", False)),
            mode=getattr(args, "mode", None),
            verbose=bool(getattr(args, "verbose", False)),
        )
        return
    if sub == "test":
        from prismor.runtime.inference_hook_cli import cmd_test
        sys.exit(cmd_test(
            url=args.url,
            secret=args.secret or os.environ.get("PRISMOR_INFERENCE_HOOK_SECRET"),
            samples=list(args.sample or []),
            frame_path=args.frame,
            tenant=args.tenant or "",
            application=args.application,
            bearer=args.bearer,
            unsigned=bool(args.unsigned),
            timeout=float(args.timeout),
            workspace=_Path(args.workspace) if getattr(args, "workspace", None) else None,
            as_json=bool(args.json),
            expect=args.expect,
        ))
    if sub == "secret":
        from prismor.runtime.inference_hook_cli import cmd_secret
        sys.exit(cmd_secret())
    parser.parse_args(["inference-hook", "--help"])
    return


# ── dashboard / serve: local web dashboard (HTTP server) ─────────────
# `dashboard` starts the server and opens a browser tab. `serve` is the
# deprecated alias that defaults to headless (no browser).
def _cmd_dashboard(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.server import run_server
    if args.command == "serve":
        sys.stderr.write(
            "Note: 'prismor serve' is a deprecated alias — use 'prismor dashboard --no-open'.\n"
        )
    registered = list_registered_workspaces()
    if not registered:
        # list_registered_workspaces skips workspaces with no DB yet, and the DB
        # appears only on the first hooked tool call: right after install-hooks
        # the old warning told people to run the command they had just run.
        from prismor.runtime.store import _registry_path
        try:
            hooked = bool(json.loads(_registry_path().read_text(encoding="utf-8")))
        except Exception:
            hooked = False
        sys.stderr.write(
            "[prismor] No activity recorded yet. It appears after an agent's first tool call in a hooked project.\n"
            if hooked else
            "[prismor] Warning: no registered workspaces found.\n"
            "         Run 'prismor install-hooks' in a project first to collect data.\n"
        )
    # dashboard opens a browser by default; serve stays headless. --no-open
    # forces headless for dashboard too.
    open_browser = args.command == "dashboard" and not getattr(args, "no_open", False)
    run_server(host=args.host, port=args.port, open_browser=open_browser, workspace=workspace)
    return


# ── info: deprecated alias of status ────────────────────────────────
def _cmd_info(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    sys.stderr.write("Note: 'prismor info' is a deprecated alias — use 'prismor status'.\n")
    _print_status_overview(workspace)
    return


# ── enroll / device identity ────────────────────────────────────────
# ── login (device-authorization sign-in for the Prismor API) ───────
def _cmd_login(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.enterprise import cli_login as _login
    from prismor.runtime.enterprise import identity as _identity

    base = getattr(args, "api_base", None)
    existing = _identity.load_identity()
    if existing and not getattr(args, "force", False):
        q = _login.quota(base=base)
        print()
        print("  This machine is already connected.")
        print(f"    Organization  {existing.get('org_name') or existing.get('org_id') or 'unknown'}")
        if q:
            _limit = q.get("limit")
            _left = "unlimited" if _limit is None else f"{q.get('remaining', 0):,} of {_limit:,} left"
            print(f"    Prismor API   {_left} this month")
        print()
        print("  Connect it to a different account with:  prismor login --force")
        print()
        return 0

    ok = _login.run_interactive(
        base=base,
        label=getattr(args, "label", None),
        set_judge_for=workspace if getattr(args, "set_judge", False) else None,
        open_browser=not getattr(args, "no_browser", False),
    )
    if not ok:
        raise SystemExit(1)
    if not getattr(args, "set_judge", False):
        print("  Use it as this workspace's judge:")
        print("    prismor login --set-judge      (or pick \"Prismor API\" in `prismor setup`)")
        print()
    print("  Check what is left any time:  prismor status")
    print()
    return 0


def _cmd_enroll(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.enterprise import identity as _identity
    token = getattr(args, "token", None) or getattr(args, "token_flag", None)
    token_file = getattr(args, "token_file", None)
    if not token and token_file:
        try:
            token = Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            sys.stderr.write(f"error: cannot read --token-file: {exc}\n")
            raise SystemExit(1)
    # The env var keeps an org-wide fleet token out of argv and shell history.
    token = token or os.environ.get("PRISMOR_ENROLL_TOKEN", "").strip()
    if not token:
        sys.stderr.write(
            "error: enrollment token required\n"
            "  Generate one in the Prismor dashboard (Admin → Devices → Enroll)\n"
            "  then run:  prismor enroll <token>\n"
            "  (or --token-file <path>, or set PRISMOR_ENROLL_TOKEN)\n"
        )
        raise SystemExit(1)
    try:
        ident = _identity.enroll(
            token,
            base=getattr(args, "api_base", None),
            label=getattr(args, "label", None),
        )
    except RuntimeError as exc:
        sys.stderr.write(f"Enrollment failed: {exc}\n")
        raise SystemExit(1)
    # Pull the org policy immediately so enforcement reflects admin intent now.
    try:
        from prismor.runtime.enterprise import remote_policy as _remote
        _remote.fetch(force=True)
    except Exception:
        pass
    # Seed the org's shadow-AI view with this machine's inventory. Without
    # this the console shows the device as "never scanned" until somebody
    # thinks to run `prismor discover --report` by hand, which is exactly
    # the state the fleet view exists to eliminate. The scan is a few
    # hundred milliseconds against an enrollment that just did a network
    # round-trip, and it stamps the daily-refresh marker so the background
    # refresh does not immediately repeat it.
    try:
        from prismor.runtime import discover as _discover
        _discover.send_report(_discover.build_report(workspace, blind_spots=True))
        _discover._stamp_report()
    except Exception:
        pass
    org = ident.get("org_name") or ident.get("org_id") or "unknown"

    # Gather local state (hooks/mode/cloak/rules) the same way `prismor status` does,
    # so the confirmation box reflects what's actually installed on this machine.
    agents_with_hooks: List[str] = []
    mode: Optional[str] = None
    for _scope_modes in _hooks_by_scope(workspace).values():
        for agent_name, agent_mode in _scope_modes.items():
            if agent_name not in agents_with_hooks:
                agents_with_hooks.append(agent_name)
            if mode is None:
                mode = agent_mode

    cloak_installed = False
    cloak_secret_count = 0
    try:
        from prismor.runtime.cloaking import status as _cloak_status_fn, list_secrets as _list_secrets
        cloak_installed = any(_cloak_status_fn(workspace=workspace, scope=sc).get("installed")
                              for sc in ("project", "user"))
        cloak_secret_count = len(_list_secrets())
    except Exception:
        pass

    rules_active = 0
    try:
        rules_active = len(PolicyEngine(workspace=workspace).rules)
    except Exception:
        pass

    full_capture = False
    try:
        from prismor.runtime.enterprise import remote_policy as _remote2
        meta_path = _remote2._meta_path()
        if meta_path.exists():
            import json as _json
            full_capture = bool(_json.loads(meta_path.read_text(encoding="utf-8")).get("full_capture"))
    except Exception:
        pass

    from prismor.runtime.tui_format import print_enroll_summary
    print_enroll_summary(
        workspace=workspace,
        org=str(org),
        device_label=str(ident.get("label")),
        device_id=str(ident.get("device_id")),
        mode=mode,
        agents=agents_with_hooks,
        rules_active=rules_active,
        cloak_installed=cloak_installed,
        cloak_secret_count=cloak_secret_count,
        full_capture=full_capture,
    )
    # One continuous flow: link the machine → guard it. Offer to install the
    # agent hooks now. Enforcement is governed by the signed policy from here
    # on, so the admin controls observe/enforce from the console with no
    # further local change.
    try:
        _offer_post_enroll_install(workspace)
    except Exception:
        pass
    # Report hook coverage now, after any install above. Otherwise it waits
    # for the first hourly heartbeat, and the console showed a device it had
    # just enrolled as "coverage not reported".
    try:
        from prismor.runtime.enterprise.heartbeat import status_record_once
        from prismor.runtime.sinks import upload_telemetry
        _status = status_record_once(workspace, force=True)
        if _status:
            upload_telemetry([_status], timeout=6.0)
    except Exception:
        pass
    return


def _cmd_wsl_sync(args: argparse.Namespace, **_: Any) -> Any:
    """Cover the signed-in user's WSL2 distros from a Windows system install.
    Run by the "Prismor WSL Sync" task as that user (distros are per user)."""
    from prismor.runtime import system_install as _sys, wsl as _wsl
    from prismor.runtime.store import prismor_home
    if not _sys.IS_WINDOWS or not _sys.is_system_managed():
        sys.stderr.write("prismor wsl-sync runs on a Windows machine with a system install "
                         "(prismor setup --system).\n")
        raise SystemExit(1)
    report = _wsl.provision_all(system_dir=_sys.system_dir(), marker=_sys.info() or {},
                                state_path=prismor_home() / "wsl.json",
                                force=bool(getattr(args, "force", False)),
                                bundle=_wsl.bundle_path())
    if report is None:
        if not getattr(args, "quiet", False):
            print("WSL coverage is off (setup --no-wsl)" if (_sys.info() or {}).get("wsl") is False
                  else "not due yet (every 10 minutes); --force to run now")
        return
    if _wsl.claude_inherits_windows():
        sys.stderr.write("prismor wsl-sync: wslInheritsWindowsSettings is set in this machine's Claude "
                         "Code policy, so Claude Code in WSL ignores the distro's hooks and runs the "
                         "Windows hook command, which cannot start there.\n")
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
    elif not getattr(args, "quiet", False):
        for d in report["distros"]:
            print(f"{d['distro']:<24} {d['status']}" + (f"  ({d['detail']})" if d.get("detail") else ""))
            if d.get("unhooked"):
                print(f"{'':<24} no Prismor hook for: {', '.join(d['unhooked'])}")
        if not report["distros"]:
            print("no running WSL distros")


def _cmd_system_sync(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import system_install as _sys
    if not _sys.is_admin():
        sys.stderr.write("prismor system-sync runs as an administrator on a system install "
                         "(sudo, an Administrator shell, or the scheduled task).\n")
        raise SystemExit(1)
    res = _sys.sync()
    for err in res["errors"]:
        sys.stderr.write(f"prismor system-sync: {err}\n")
    if not getattr(args, "quiet", False):
        print(f"policy pulled: {res['policy_pulled']}  homes: {res['homes']}  "
              f"telemetry pending: {res['pending_before']} -> {res['pending_after']}")
    if res["errors"]:
        raise SystemExit(1)
    return


def _cmd_enroll_status(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.enterprise import identity as _identity
    ident = _identity.load_identity()
    public = None if ident else _identity.keyless_identity()
    if public and not _identity.revoked_info():
        # System install, seen by a user: the key is the admin's, and the
        # admin's `prismor system-sync` does all control-plane traffic.
        print("Enrolled (system install — the device key is held by the administrator)")
        print(f"  org:        {public.get('org_name') or public.get('org_id')}")
        print(f"  device id:  {public.get('device_id')}")
        print(f"  label:      {public.get('label')}")
        try:
            from prismor.runtime.enterprise import remote_policy as _remote
            meta = json.loads(_remote._meta_path().read_text(encoding="utf-8"))
            age = int(time.time() - float(meta.get("fetched_at") or 0))
            print(f"  policy:     v{meta.get('version')} (pulled {age}s ago by system-sync)")
        except Exception:
            print("  policy:     not pulled yet (system-sync runs every minute)")
        return
    if not ident:
        print("Not enrolled. Run `prismor enroll <token>` to link this machine to an org.")
        # Non-zero so an MDM compliance / detection script can tell.
        raise SystemExit(1)
    revoked = _identity.revoked_info()
    # An env key (PRISMOR_AGENT_KEY) carries no org/device/label, so the
    # local view alone prints "org: None" on a perfectly healthy deployed
    # agent - and prints "Enrolled" for a revoked one. Unless revocation is
    # already recorded locally, ask the server so the headline reflects
    # what the control plane says, not what a file on this machine claims.
    if revoked:
        verified = {"ok": False, "error": revoked.get("reason") or "device revoked"}
    else:
        print("Checking enrollment with the control plane...", flush=True)
        verified = _identity.verify_remote()
    if revoked:
        print("Enrolled — but the control plane REJECTED this device's key")
        print(f"  reason:     {revoked.get('reason') or 'rejected (401/403)'}")
        # Be precise about what stops: once the revocation marker is set,
        # workspace_scope resolves every workspace to local, so the engine
        # no longer merges the org overlay at all. Saying "last good policy
        # still applies" describes the unreachable-control-plane case, not
        # this one, and overstates what is still protecting the machine.
        print("  This device was removed or revoked by an org admin. Org policy no")
        print("  longer applies here and nothing is reported to the org; the built-in")
        print("  and project rules still run. Re-link with: prismor enroll <token>")
    elif verified.get("ok"):
        print("Enrolled and verified")
    elif "unreachable" in str(verified.get("error", "")):
        print("Enrolled — control plane unreachable, could not verify")
        print("  Local protection continues on the last good policy; events spool.")
    else:
        print("NOT usable — the control plane refused this key")
        print(f"  reason:     {verified.get('error')}")
        print("  Nothing this machine does will reach the console. Re-mint the agent")
        print("  key (console → Connections) or re-enroll with: prismor enroll <token>")
    if verified.get("ok"):
        print(f"  org:        {ident.get('org_name') or verified.get('org') or ident.get('org_id')}")
        print(f"  device id:  {ident.get('device_id') or verified.get('device_id')}")
        print(f"  label:      {ident.get('label') or '(from key)'}"
              + (f"  [{verified.get('kind')}]" if verified.get("kind") else ""))
    else:
        print(f"  org:        {ident.get('org_name') or ident.get('org_id')}")
        print(f"  device id:  {ident.get('device_id')}")
        print(f"  label:      {ident.get('label')}")
    print(f"  api base:   {ident.get('api_base')}")
    if verified.get("ok"):
        print(f"  verified:   ✓ control plane accepted this key (policy v{verified.get('version')})")
    else:
        print(f"  verified:   ✗ {verified.get('error')}")
    try:
        from prismor.runtime.enterprise import remote_policy as _remote
        meta_path = _remote._meta_path()
        if meta_path.exists():
            import json as _json
            meta = _json.loads(meta_path.read_text(encoding="utf-8"))
            print(f"  policy:     v{meta.get('version')} (scope: {meta.get('scope')})")
            if meta.get("full_capture"):
                print("  capture:    FULL — flagged events include scrubbed content (org admin opt-in)")
            else:
                print("  capture:    redacted — only metadata + hashes leave this machine")
    except Exception:
        pass
    try:
        from prismor.runtime.enterprise import telemetry_spool as _spool
        pending = _spool.pending_count()
        if pending:
            print(f"  telemetry:  {_spool_status_line(pending, _spool.upload_failures(), verified)}")
    except Exception:
        pass
    # Hook coverage — an enrolled device with an unguarded agent is trivially
    # bypassable (just work in that agent / an un-hooked directory).
    try:
        from prismor.runtime.hooks import coverage as _coverage
        cov = _coverage(workspace)
        if cov:
            parts = []
            unguarded = []
            for agent, s in cov.items():
                if s["global"] and not s.get("foreign"):
                    parts.append(f"{agent} (all projects)")
                elif s["global"] and s["project"]:
                    parts.append(f"{agent} (this project only; the global hook is another Prismor install's)")
                elif s["global"]:
                    parts.append(f"{agent} (all projects, via another Prismor install — not this enrollment)")
                elif s["project"]:
                    parts.append(f"{agent} (this project only)")
                else:
                    parts.append(f"{agent} UNGUARDED")
                    unguarded.append(agent)
            print(f"  coverage:   {', '.join(parts)}")
            if unguarded:
                print(f"  ⚠ {', '.join(unguarded)} has no Prismor hook — guard the machine: "
                      f"prismor setup --scope global")
    except Exception:
        pass
    # Unreachable is still enrolled (it spools and retries); revoked or a
    # refused key is not, and a compliance check must see that.
    if revoked or (not verified.get("ok") and "unreachable" not in str(verified.get("error", ""))):
        raise SystemExit(1)
    return


def _cmd_doctor(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    _run_doctor(workspace, as_json=bool(getattr(args, "json", False)),
                self_test=bool(getattr(args, "self_test", False)))
    return


def _cmd_trail(args: argparse.Namespace, **_: Any) -> Any:
    _run_trail(args)
    return


def _cmd_query(args: argparse.Namespace, **_: Any) -> Any:
    _run_query(args)
    return


def _cmd_storage(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import storage
    raise SystemExit(storage.run(args.action, args.older_than, args.json))


def _cmd_docs(args: argparse.Namespace, **_: Any) -> Any:
    _run_docs(args)
    return


def _cmd_attest(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    _run_attest(args, workspace, repo_root)
    return


def _cmd_discover(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    _run_discover(args, workspace, repo_root)
    return


def _cmd_aibom(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import aibom as _aibom
    raise SystemExit(_aibom.run(workspace, fmt=args.format, output=args.output))


def _cmd_logout(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.enterprise import identity as _identity, remote_policy as _remote
    had = _identity.clear_identity()
    _identity.clear_revoked()
    from prismor.runtime.enterprise import proxy_route as _route
    _route.reconcile()  # un-enrolled: agents stop using the org's proxy
    try:
        from prismor.runtime.enterprise import telemetry_spool as _spool
        _spool.clear()
    except OSError:
        pass
    # Clear all enrolled-state residue (audit #18): cached policy/sig/meta,
    # plus the heartbeat counter (session metadata) and workspace-scope map.
    _home = _identity.prismor_home()
    for p in (_remote.cached_policy_path(), _remote._cached_sig_path(), _remote._meta_path(),
              _home / "heartbeat.json", _home / "workspace-scopes.json",
              _home / "cloak_patterns.org.txt"):
        try:
            if p.exists():
                p.unlink()
        except OSError:
            pass
    print("Un-enrolled." if had else "This machine was not enrolled.")
    return


# ── pause / pause-hard / resume: suspend local ENFORCEMENT without ──────
# uninstalling hooks or touching observe-mode screening/telemetry.
def _cmd_unlock(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    raise SystemExit(_unlock_cmd(args, workspace))


def _cmd_approvals(args: argparse.Namespace, **_: Any) -> Any:
    raise SystemExit(_approvals_cmd(args))


def _local_time(ts: Any) -> str:
    """`Fri 25 Dec 05:15 IST`: a bare 05:15 does not say which day, or whose clock."""
    return datetime.fromtimestamp(float(ts)).astimezone().strftime("%a %d %b %H:%M %Z")


def _cmd_pause(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import pause as _pause
    _floor = bool(getattr(args, "hard", False))
    _typed: Dict[str, str] = {}
    refused = _pause_refusal(args.command, workspace, floor=_floor, typed=_typed)
    if not refused and _pause.needs_password() and not _typed.get("password"):
        # An unlock window lets the agent in without the password, but a
        # pause is signed with it now, so a person has to type it.
        refused = (f"prismor {args.command} needs the unlock password typed at a terminal; "
                   "an unlock window can't sign a pause. Ask the user to run it.")
    if refused:
        print(refused)
        raise SystemExit(1)
    # `pause --indefinite` is the spelling; `pause-hard` stays as an alias.
    hard = args.command == "pause-hard" or bool(getattr(args, "indefinite", False))
    if hard and getattr(args, "duration", None):
        print(f"  {_color('✗', _RED)} --for and --indefinite contradict each other; pick one.")
        raise SystemExit(2)
    duration_s: Optional[int] = None
    raw_duration = getattr(args, "duration", None)
    if raw_duration:
        try:
            duration_s = _pause.parse_duration(raw_duration)
        except ValueError:
            print(f"  {_color('✗', _RED)} Could not read duration '{raw_duration}'. Use e.g. 30m, 2h, 1d.")
            raise SystemExit(2)
        if duration_s <= 0:
            print(f"  {_color('✗', _RED)} Duration must be positive.")
            raise SystemExit(2)
    # Attribute the pause to the enrolled member when we know them.
    by = ""
    try:
        from prismor.runtime.enterprise import identity as _identity
        ident = _identity.load_identity() or {}
        by = ident.get("user_id") or ident.get("label") or ""
    except Exception:
        pass
    rec = _pause.set_paused(duration_seconds=duration_s, reason=getattr(args, "reason", "") or "", by=by, hard=hard,
                            floor=_floor, password=_typed.get("password", ""))
    # Fire one heartbeat now so the console flips to "paused" within ~30s.
    try:
        _pause.beat(agent="claude", state=rec)
    except Exception:
        pass
    print()
    print(f"  {_color('⏸  Prismor paused', _YELLOW)} — policy enforcement is off; observe-mode screening keeps running.")
    if _floor:
        print(f"  {_color(_pause.hard_note(_pause.active_state()), _YELLOW)}")
        if rec.get("floor_until") and rec.get("floor_until") != rec.get("until"):
            _fu = _local_time(rec["floor_until"])
            print(f"  {_color('Floor rules come back at ' + _fu + ' (24h at most); the pause itself stays.', _DIM)}")
    else:
        print(f"  {_pause.FLOOR_NOTE} To lift them too: prismor pause --hard")
    if rec.get("until"):
        print(f"  {_color('Auto-resumes at ' + _local_time(rec['until']), _DIM)}" + (f" (in {raw_duration})." if raw_duration else " (24h)."))
    else:
        print(f"  {_color('Stays paused until you run', _DIM)} prismor resume.")
    print(f"  {_color('Resume anytime:', _GREEN)} prismor resume")
    print()
    return


def _cmd_resume(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import pause as _pause
    _prev_local = _pause._local_state()
    _had_local_floor = bool(_prev_local and _prev_local.get("floor") is True)
    existed = _pause.clear_paused()
    # An org pause is not ours to lift — clearing the local marker above is
    # still right (it stops a stale local pause outliving the org one, and
    # turns floor rules back on if `pause --hard` was active), but
    # enforcement stays off, so say so rather than printing "resumed" over a
    # machine that is still paused.
    _org = _pause.org_state()
    if _org is not None and _org.get("paused"):
        why = f' Reason: "{_org.get("reason")}".' if _org.get("reason") else ""
        if _had_local_floor:
            print(f"  {_color('▶  Floor rules are active again', _GREEN)} — cleared your local `pause --hard` floor lift.")
        print(f"  {_color('⏸  Still paused by your organization', _YELLOW)} — this was pushed from the Prismor console.{why}")
        print(f"  {_color('Ask an admin to resume it there; `prismor resume` cannot lift an org pause.', _DIM)}")
        return
    if existed:
        # Push the resume immediately so the console clears its "paused"
        # badge now, instead of waiting on the next real tool call.
        try:
            _pause.beat_resumed(agent="claude")
        except Exception:
            pass
        print(f"  {_color('▶  Prismor resumed', _GREEN)} — enforcement is active again.")
    else:
        print("  Prismor was not paused.")
    return


# ── workspace: show/set whether THIS workspace is org-managed or personal ──
def _cmd_workspace(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.enterprise import workspace_scope as _scope
    from prismor.runtime.enterprise import identity as _identity
    action = getattr(args, "action", None)
    if action in ("managed", "personal") and not _identity.load_identity():
        sys.stderr.write(f"prismor workspace {action}: this machine is not enrolled, so a scope override "
                         "has no effect until it is. Run `prismor enroll <token>` first. Nothing was changed.\n")
        raise SystemExit(1)
    if action in ("managed", "personal", "auto"):
        _scope.set_override(workspace, None if action == "auto" else action)
        print(f"Set scope override for this workspace → {action}")
    info = _scope.resolve_scope(workspace)
    ident = _identity.load_identity()
    print(f"Workspace:  {workspace}")
    _in_git = any((p / ".git").exists() for p in (Path(workspace).resolve(), *Path(workspace).resolve().parents))
    print(f"  git remote: {info.get('remote') or ('(none — this git repo has no remote)' if _in_git else '(not a git repo)')}")
    if not ident:
        print("  scope:      local-only (this machine is not enrolled)")
        print("  → Local protection is active. Nothing is reported anywhere.")
        return
    scope = info.get("scope")
    reason = info.get("reason")
    if scope == "managed":
        why = {"org_claimed": "matches an org-claimed repo pattern (cannot be downgraded)",
               "opt_in": "you opted this repo in",
               "org_no_personal": "your org has disabled personal workspaces on enrolled devices (cannot be downgraded)",
               "default_all": "your org governs all enrolled machines (no per-repo scoping set)"}.get(reason, reason)
        print(f"  scope:      ORG-MANAGED — {why}")
        print(f"  org:        {ident.get('org_name') or ident.get('org_id')}")
        print("  → Org policy applies and redacted telemetry is reported to your org.")
        # No "run `prismor workspace personal`" hint here: on an enrolled
        # device that is advertising the way out of governance (same call
        # as store.py's refusal message). It stays in `--help`, and orgs
        # can forbid it outright with allow_personal_workspaces=false.
    elif reason == "revoked":
        print("  scope:      local-only — this device was removed or revoked by your org admin")
        print("  → Org policy no longer applies and nothing is reported to the org;")
        print("    the built-in and project rules still run.")
        print("  → To rejoin, ask an admin for a new enrollment token: prismor enroll <token>")
    else:
        why = {"opt_out": "you marked it personal", "personal": "not an org-claimed repo",
               "env_opt_out": "PRISMOR_WORKSPACE_SCOPE opts this process out"}.get(reason, reason)
        print(f"  scope:      personal / local-only — {why}")
        print("  → Local protection is active, but what you do here is not reported to your org")
        print("    and no org policy applies. Use `prismor workspace managed` to opt in.")
        print("    A session that also works in an org repo is marked as partial on the console.")
    pats = _scope.org_managed_patterns()
    if pats:
        print(f"  org claims: {', '.join(pats)}")
    return


def _cmd_hosted_proxy(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import hosted_proxy_cli
    hosted_proxy_cli.connect(args.name, args.env_file, args.base_env, args.key_env,
                             args.endpoint, args.provider)
    return


# ── report-fp: ask a human to review a block as a false positive ───
def _cmd_report_fp(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.enterprise import fp_report as _fp
    res = _fp.report(args.event_id, args.reason)
    if not res.get("ok"):
        print(f"Report failed: {res.get('error')}")
        if res.get("status") == 404:
            # Warned/observed records ride the spool (up to ~60s); a report
            # sent right after the call can beat its own event there.
            print("If the block just happened, the event may not have reached the console yet. Try again in a minute.")
        raise SystemExit(1)
    if res.get("reported"):
        print(f"Reported {args.event_id} as a likely false positive. Nothing is unblocked until a reviewer agrees.")
    else:
        label = str(res.get("label") or "").replace("_", " ")
        print(f"A reviewer already marked {args.event_id} {label}; the report was not filed.")
    if res.get("url"):
        print(f"Give the user this link to confirm or reject it: {res['url']}")
    if res.get("reported"):
        print("An admin can allow this exact call there (Allow -> This exact call). When the user says")
        print("it is allowed, wait 30 seconds and retry the same call unchanged. Do not work around")
        print("the block while you wait.")
    return


# ── exempt: request an admin exemption for THIS repo ───────────────
def _cmd_exempt(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.enterprise import identity as _identity, workspace_scope as _scope
    ident = _identity.load_identity()
    if not ident:
        print("This machine is not enrolled. Run `prismor enroll <token>` first.")
        raise SystemExit(1)
    remote = _scope.detect_git_remote(workspace)
    if not remote:
        print("Not a git repo (no origin remote) — can't request an exemption here.")
        raise SystemExit(1)
    reason = getattr(args, "reason", None)
    if not reason:
        print("A reason is required: prismor exempt request --reason \"why this repo needs it\"")
        raise SystemExit(1)
    import json as _json, urllib.request, urllib.error
    from prismor.runtime import http_ua as _http_ua
    base = str(ident.get("api_base") or _identity.api_base()).rstrip("/")
    payload = _json.dumps({"repo": remote, "reason": reason}).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/api/devices/exemptions", data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": _http_ua.user_agent(),
                 "Authorization": f"Bearer {ident.get('device_key')}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # fixed or operator-configured URL  # nosec B310
            body = _json.loads(resp.read().decode("utf-8"))
        from prismor.runtime.enterprise import exemption_status as _exs
        _exs.record_request(remote, reason, (body or {}).get("id") if isinstance(body, dict) else None)
        print(f"Exemption requested for {remote}.")
        print(f"  reason: {reason}")
        print("  → An admin must approve it before any rule is relaxed. Until then,")
        print("    this repo keeps full org policy. The request is visible in the admin console.")
        print("  → Once approved it applies at the next policy check (every 30s while an agent")
        print("    works here). `prismor doctor` pulls now and shows where it stands.")
        print("  → A repo exemption relaxes non-floor rules only. For a floor-rule block, report the")
        print("    blocked event instead: prismor report-fp <event-id> --reason \"<why>\" (the id is in")
        print("    the block message); an admin can then allow that exact call.")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:200] if exc.fp else ""
        print(f"Request failed ({exc.code}): {detail or exc.reason}")
    except (urllib.error.URLError, ValueError, OSError) as exc:
        print(f"Request failed: {exc}")
    return


# ── check: quick pre-check a command or path ───────────────────────
def _cmd_check(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    engine = PolicyEngine(workspace=workspace)

    # --from-log: replay a session file through the current policy
    if getattr(args, "from_log", None):
        log_path = Path(args.from_log)
        if not log_path.exists():
            sys.stderr.write(f"error: log file not found: {log_path}\n")
            raise SystemExit(1)
        total_findings: List[Dict[str, Any]] = []
        total_events = 0
        for line in log_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            total_events += 1
            # Accept either already-normalised events or raw hook payloads.
            if "type" not in event and "hook_event_name" in event:
                # map Claude-style hook to normalised event
                if "tool_input" in event and isinstance(event["tool_input"], dict):
                    cmd = event["tool_input"].get("command")
                    path_v = event["tool_input"].get("file_path")
                    if cmd:
                        event = {"type": "shell", "command": cmd}
                    elif path_v:
                        t = "file_read" if event.get("hook_event_name") == "PreToolUse" else "file_read"
                        event = {"type": t, "path": path_v}
            total_findings.extend(engine.evaluate(event, total_events))
        print(f"Replayed {total_events} event(s) from {log_path}")
        if not total_findings:
            print(_color("PASS", _GREEN) + "  no findings")
            return
        _print_findings(total_findings, engine=engine,
                        explain=args.explain, suggest=args.suggest_allowlist)
        if any(_blocks(f) for f in total_findings):
            raise SystemExit(2)
        raise SystemExit(1)

    if not args.value:
        sys.stderr.write("error: either a value or --from-log is required\n")
        raise SystemExit(2)

    if args.explain and args.type == "text":
        findings = engine.check_text(args.value, include_suppressed=True)
    elif args.explain:
        # Explaining means showing what an allowlist swallowed too, which
        # check_command/check_path do not surface.
        _etype = {"command": "shell", "read": "file_read",
                  "write": "file_write", "text": "text"}[args.type]
        _field = "path" if args.type in ("read", "write") else (
            "text" if args.type == "text" else "command")
        findings = engine.evaluate({"type": _etype, _field: args.value}, 1,
                                   include_suppressed=True)
    elif args.type == "command":
        findings = engine.check_command(args.value)
    elif args.type in ("read", "write"):
        event_type = "file_read" if args.type == "read" else "file_write"
        findings = engine.check_path(args.value, event_type=event_type)
    elif args.type == "text":
        findings = engine.check_text(args.value)
    else:
        findings = engine.check_command(args.value)

    _align_check_with_hook(engine, findings, workspace, args.type)
    _paused = _pause_note()
    # The cloak guards (env files, the publish gate, raw secrets) are hooks,
    # not policy: run the installed ones too, or PASS here meant nothing.
    _cloak = ""
    if args.type in ("command", "read"):
        from prismor.runtime.cloaking.installer import precheck as _cloak_precheck
        _cloak = _cloak_precheck(
            "Bash" if args.type == "command" else "Read",
            {"command": args.value} if args.type == "command" else {"file_path": args.value},
            workspace=Path(workspace), cwd=os.getcwd())

    if engine.project_policy_error and not engine.project_policy_fallback:
        # The project's rules are not loaded: PASS here would be a verdict
        # on the built-in floor alone. Say so and do not exit 0.
        sys.stderr.write(
            f"[prismor] WARNING: project policy is invalid, so only built-in and org rules "
            f"were checked: {engine.project_policy_error}\n"
            "          Fix it, then: prismor policy validate\n")
        if not any(_blocks(f) for f in findings):
            if findings:
                _print_findings(findings, engine=engine, explain=args.explain,
                                suggest=args.suggest_allowlist, input_value=args.value)
            raise SystemExit(2)

    if not findings and not _cloak:
        print(_color("PASS", _GREEN) + f"  {args.value}")
        if _paused:
            print(_paused)
        return

    if findings:
        _print_findings(findings, engine=engine,
                        explain=args.explain, suggest=args.suggest_allowlist,
                        input_value=args.value)
    if _cloak:
        print(_color("BLOCK", _RED) + f"  [cloaking] {_cloak}")
    if _paused:
        print(_paused + (" Cloaking still applies while paused." if _cloak else ""))
    if _cloak:
        raise SystemExit(2)

    # Exit 2 if a finding would actually block, 1 if one warns, asks for
    # approval, defers or rewrites the call, 0 for log-only — keyed on the
    # effective verdict, so a CI gate reflects what this policy does rather
    # than what its rules would like to do.
    if any(_blocks(f) for f in findings):
        _report_agent_precheck(engine, findings, workspace, args.type, args.value)
        raise SystemExit(2)
    if any(_effective_verdict(f) in ("WARN", "STEP_UP", "DEFER", "MODIFY") for f in findings):
        raise SystemExit(1)
    return


# ── semantic-check: run the hybrid semantic injection guard ──────
def _cmd_semantic_check(args: argparse.Namespace, **_: Any) -> Any:
    text = args.text
    if not text:
        # Only fall back to stdin when something is actually piped in.
        # On an interactive terminal `sys.stdin.read()` blocks forever, so
        # a bare `prismor semantic-check` (or an empty-string argument)
        # would hang with no prompt and no hint. Fail fast with usage.
        if sys.stdin.isatty():
            sys.stderr.write(
                "error: no text provided\n"
                "  pass it as an argument:  prismor semantic-check \"<text>\"\n"
                "  or pipe it via stdin:     echo \"<text>\" | prismor semantic-check\n"
            )
            raise SystemExit(1)
        try:  # bytes, so a UTF-16 (PowerShell 5.1) pipe is decoded by its BOM
            from prismor.runtime.winutil import decode_bytes
            text = decode_bytes(sys.stdin.buffer.read())
        except AttributeError:
            text = sys.stdin.read()
    if not text or not text.strip():
        sys.stderr.write("error: no text provided (pass as an argument or pipe via stdin)\n")
        raise SystemExit(1)

    mode = args.mode
    cli_path = getattr(args, "cli_path", None)
    if mode == "hybrid":
        from prismor.runtime.semantic_guard_v2 import SemanticGuardV2, from_config
        provider = getattr(args, "provider", None)
        if provider:
            guard = SemanticGuardV2(cli_path=cli_path, model=args.model, provider=provider)
        else:
            # Same judge the hooks use here: the workspace policy's choice,
            # else $PRISMOR_SEMANTIC_PROVIDER. A CLI judge is allowed because
            # this command was asked to judge.
            try:
                # Aliased: a bare `PolicyEngine` here would make the name
                # local to this whole function and break every other branch.
                from prismor.runtime.policy_engine import PolicyEngine as _Engine
                _sg = dict(_Engine(workspace=Path.cwd()).semantic_guard_config or {})
            except Exception:
                _sg = {}
            if str(_sg.get("mode", "hybrid")).lower() == "auto":
                _sg["mode"] = "hybrid"
            _over = {"cli_path": cli_path} if cli_path else {}
            if args.model:
                _over["model"] = args.model
            guard = from_config(_sg, **_over)
            if guard is None:  # the policy says heuristics only
                mode = "heuristic"
    if mode == "hybrid":
        result = guard.analyze(text)
        payload = {
            "mode": guard.mode,
            "escalated": result.escalated,
            "heuristic": result.heuristic.to_dict(),
            "llm": result.llm.to_dict() if result.llm else None,
            "final": result.final.to_dict(),
        }
    else:
        from prismor.runtime.semantic_guard import SemanticGuard
        guard = SemanticGuard(model=args.model, force_heuristic=(mode == "heuristic"))
        payload = {"mode": guard.mode, "final": guard.analyze(text).to_dict()}

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        final = payload["final"]
        color = _RED if final["recommended_action"] == "block" else (
            _YELLOW if final["recommended_action"] == "warn" else _GREEN
        )
        print(f"Mode:   {payload['mode']}")
        if "escalated" in payload:
            print(f"LLM escalated: {payload['escalated']}")
        print(f"Score:  {final['risk_score']}")
        print(f"Category: {final['category']}")
        print(f"Reason: {final['reason']}")
        print(_color(f"Action: {final['recommended_action']}", color))
    if payload["final"]["recommended_action"] == "block":
        raise SystemExit(2)
    if payload["final"]["recommended_action"] == "warn":
        raise SystemExit(1)
    return


# ── scan: scan MCP servers and skills ────────────────────────────
def _cmd_scan(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.scanner import scan_skills
    result = scan_skills(
        workspace=workspace,
        agent=getattr(args, "agent", None),
        scope=getattr(args, "scope", "all") or "all",
    )

    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
        # Same exit code as text mode: 2 when any finding blocks.
        if any(f.get("action") == "block" for f in result["findings"]):
            raise SystemExit(2)
        return

    configs = result["configs"]
    findings = result["findings"]
    n_entries = result["entries"]
    summary = result["summary"]

    print()
    print(f"  {_color('PRISMOR', _BOLD)}  skill scanner")
    print(f"  {_color('─' * 50, _DIM)}")
    print()

    if not configs:
        print(f"  {_color('No agent configs found.', _DIM)}")
        print(f"  Looked for MCP/skill configs in Claude Code, Cursor, Windsurf, OpenClaw, Hermes.")
        print()
        return

    for cfg in configs:
        scope = cfg.get("scope", "project")
        print(
            f"  {_color('Config:', _GREEN)}  [{cfg['agent']}] "
            f"{_color(f'({scope})', _DIM)} {cfg['path']}"
        )
    print(f"  {_color('Entries:', _GREEN)} {n_entries} skill(s) / MCP server(s)")
    print()

    if not findings:
        print(f"  {_color('PASS', _GREEN)}  No issues found across {n_entries} entries.")
        print()
        return

    for f in findings:
        sev = f["severity"]
        color = _RED if sev == "CRITICAL" else _YELLOW if sev == "HIGH" else _DIM
        action_label = f.get("action", "warn").upper()
        scope = f.get("scope", "project")
        print(f"  {_color(f'[{sev}]', color)}  {f['title']}")
        print(
            f"           skill: {_color(f['skillName'], _CYAN)}  "
            f"({f['agent']}, {scope} scope)"
        )
        print(f"           rule: {f.get('ruleId', '?')}  ({action_label})")
        evidence = f.get("evidence", "")
        if evidence:
            # Truncate long evidence lines for display
            if len(evidence) > 100:
                evidence = evidence[:97] + "..."
            print(f"           evidence: {_color(safe_text(evidence), _DIM)}")
        print()

    # Summary line
    parts = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = summary.get(sev, 0)
        if count:
            color = _RED if sev == "CRITICAL" else _YELLOW if sev == "HIGH" else _DIM
            parts.append(_color(f"{count} {sev.lower()}", color))
    print(f"  {_color('─' * 50, _DIM)}")
    print(f"  {len(findings)} finding(s): {', '.join(parts)}")
    n_user = sum(1 for f in findings if f.get("scope") == "user")
    if n_user:
        print(
            f"  {_color(f'{n_user} of these come from user-level configs on this machine, ', _DIM)}"
            f"{_color('not from the workspace (--scope project to exclude).', _DIM)}"
        )

    has_blocking = any(f.get("action") == "block" for f in findings)
    if has_blocking:
        print(f"  {_color('Recommendation: review blocking findings before using these skills.', _RED)}")
    print()

    if has_blocking:
        raise SystemExit(2)
    return


# ── feed: advisory feed date, source and update ─────────────────
def _feed_line(info: Dict[str, Any]) -> str:
    """`2026-10-22 (bundled), 58 days old`: shared by status, audit and feed."""
    if not info.get("updated"):
        return "no usable advisory feed"
    line = f"{str(info['updated'])[:10]} ({info['source']})"
    age = info.get("age_days")
    if age:
        line += f", {age} day{'s' if age != 1 else ''} old"
    return line


def _cmd_feed(args: argparse.Namespace, repo_root: Path, **_: Any) -> Any:
    from prismor.runtime import feed_update
    from prismor.runtime.feed import STALE_AFTER_DAYS, feed_info
    as_json = getattr(args, "json", False)
    if getattr(args, "feed_command", None) == "update":
        result = feed_update.update()
        result["feed"] = feed_info(repo_root)
        code = 0 if result["status"] in ("updated", "current", "skipped") else 1
        if as_json:
            print(json.dumps(result, indent=2))
            raise SystemExit(code)
        status = result["status"]
        if status == "updated":
            print(f"Advisory feed updated: {_feed_line(result['feed'])}, {result['advisories']} advisories.")
        elif status == "current":
            print(f"Advisory feed is already the latest: {_feed_line(result['feed'])}.")
        elif status == "skipped":
            print(f"Not downloaded: {result['detail']}. In use: {_feed_line(result['feed'])}.")
        else:
            print(f"Advisory feed not updated ({status}): {result['detail']}", file=sys.stderr)
            print(f"Still in use: {_feed_line(result['feed'])}.", file=sys.stderr)
        raise SystemExit(code)
    info = feed_info(repo_root)
    info["url"] = feed_update.feed_url()
    if as_json:
        print(json.dumps(info, indent=2))
        return
    print(f"Advisory feed: {_feed_line(info)}, {info['advisories']} advisories")
    print(f"Update with:   prismor feed update (from {info['url']})")
    if info["stale"]:
        print(f"The feed is more than {STALE_AFTER_DAYS} days old. Run: prismor feed update")
    return


# ── deps: dependency-to-feed correlation ─────────────────────────
def _cmd_deps(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    from prismor.runtime.deps import scan_workspace as deps_scan
    feed = load_feed(repo_root)
    result = deps_scan(workspace, feed, osv=not getattr(args, "offline", False))
    # One exit code for text and JSON: 1 on a known-bad dependency, a HIGH
    # integrity issue, or a manifest that could not be parsed.
    _deps_exit = 1 if (
        result["feed_matches"] or result.get("parse_errors")
        or any(i["severity"] == "HIGH" for i in result.get("integrity_issues", []))
    ) else 0

    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
        raise SystemExit(_deps_exit)

    print()
    print(f"  {_color('PRISMOR', _BOLD)}  dependency check")
    print(f"  {_color('─' * 50, _DIM)}")
    print()

    manifests = result["manifests"]
    if not manifests:
        print(f"  {_color('No dependency manifests or lockfiles found.', _DIM)}")
        print()
        return

    for m in manifests:
        print(f"  {_color('Manifest:', _GREEN)}  [{m['ecosystem']}] {m['path']}")
    print(f"  {_color('Dependencies:', _GREEN)} {result['dependencies']} total")
    print()
    for pe in result.get("parse_errors", []):
        print(f"  {_color('ERROR', _RED)}  could not parse {pe['path']}: {pe['error']}")
    if result.get("parse_errors"):
        print()

    feed_matches = result["feed_matches"]
    lockfile_issues = result["lockfile_issues"]
    _src_label = {"feed": "advisory feed", "ioc": "IOC list", "osv": "OSV.dev"}
    integrity_issues = result.get("integrity_issues", [])

    for why in result.get("unchecked", []):
        print(f"  {_color('WARN', _YELLOW)}  not checked for known malware: {why}")

    if not feed_matches and not lockfile_issues and not integrity_issues:
        if not result.get("parse_errors") and not result.get("unchecked"):
            print(f"  {_color('PASS', _GREEN)}  No known vulnerabilities or lockfile issues found.")
            print()
        raise SystemExit(_deps_exit)

    if feed_matches:
        print(f"  {_color('Known vulnerable or malicious dependencies:', _BOLD)}")
        for match in feed_matches:
            sev = match["severity"]
            color = _RED if sev in ("critical", "high") else _YELLOW
            print(f"    {_color(f'[{sev.upper()}]', color)}  {match['advisory_id']}: {match['title']}")
            print(f"             affected: {match['affected']}  (source: {_src_label.get(match.get('source'), match.get('source', 'feed'))})")
            if match.get("action"):
                print(f"             action: {match['action']}")
        print()

    if lockfile_issues:
        print(f"  {_color('Lockfile issues:', _BOLD)}")
        for issue in lockfile_issues:
            sev = issue["severity"]
            print(f"    {_color(f'[{sev}]', _YELLOW)}  {issue['message']}")
        print()

    if integrity_issues:
        print(f"  {_color('Lockfile integrity issues:', _BOLD)}")
        for issue in integrity_issues:
            sev = issue["severity"]
            color = _RED if sev == "HIGH" else _YELLOW
            print(f"    {_color(f'[{sev}]', color)}  {issue['message']}")
            print(f"             lockfile: {issue.get('lockfile','')}")
        print()

    # Summary
    total_issues = len(feed_matches) + len(lockfile_issues) + len(integrity_issues)
    print(f"  {_color('─' * 50, _DIM)}")
    print(f"  {total_issues} issue(s) found")
    print()

    raise SystemExit(_deps_exit)


# ── audit judge: an LLM judge reviews a sample of allowed calls ──
def _cmd_audit_judge(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import judge_audit as _ja
    try:
        report = _ja.run(workspace, since=args.since, sample=args.sample,
                         max_n=args.max_n, dry_run=args.dry_run)
    except (_ja.JudgeNotConfigured, ValueError) as exc:
        sys.stderr.write(f"prismor audit judge: {exc}\n")
        raise SystemExit(2)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Judge audit: {report['eligible']} allowed call(s) in the last {report['window']}, "
              f"{report['sampled']} sampled at {report['sample_rate']:g} (max {report['max']})")
        if report["dry_run"]:
            for ev in report["events"]:
                print(f"  would judge  {ev['event_id']}  {ev['ts']}  {ev['type']}")
            print("Dry run: no judge calls made.")
        else:
            print(f"Judged {report['judged']}, flagged {len(report['flagged'])}"
                  + (f", {report['unjudged']} unjudged (judge failed or over budget; retried next run)"
                     if report["unjudged"] else ""))
            for hit in report["flagged"]:
                print(_color(f"  FLAGGED  {hit['event_id']}  {hit['tool']}  "
                             f"{hit['category']} {hit['risk_score']:.2f}", _YELLOW))
                print(f"           {hit['reason']}")
            if report["flagged"]:
                print("Allowed calls are never blocked retroactively. Inspect one with: "
                      "prismor query \"SELECT * FROM judge_audit WHERE verdict='flagged'\"")
    return


# ── audit: full security posture check ──────────────────────────
def _cmd_audit(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    from prismor.runtime.audit import run_audit, apply_fixes
    findings = run_audit(workspace=workspace, repo_root=repo_root)

    # Exit code, shared by text and JSON: 2 critical, 1 high/medium, 0 clean.
    _audit_exit = 2 if any(f.severity == "CRITICAL" for f in findings) else (
        1 if any(f.severity in ("HIGH", "MEDIUM") for f in findings) else 0)

    if getattr(args, "json", False):
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        raise SystemExit(_audit_exit)

    print()
    print(f"  {_color('PRISMOR', _BOLD)}  security audit")
    print(f"  {_color('─' * 58, _DIM)}")
    print()

    # Group findings by category for clean display
    categories_seen: list[str] = []
    grouped: dict[str, list] = {}
    for f in findings:
        if f.category not in grouped:
            grouped[f.category] = []
            categories_seen.append(f.category)
        grouped[f.category].append(f)

    # Category display labels
    _CAT_LABELS = {
        "hooks": "Hook Integrations",
        "policy": "Policy Coverage",
        "cloaking": "Cloaking (Secret Prevention)",
        "permissions": "Secret Permissions",
        "feed": "Threat Feed",
        "network": "Network Isolation",
        "sandbox": "Sandbox",
        "supply_chain": "Supply Chain",
    }

    _SEV_ICON = {
        "CRITICAL": _color("CRITICAL", _RED),
        "HIGH":     _color("HIGH", _RED),
        "MEDIUM":   _color("MEDIUM", _YELLOW),
        "LOW":      _color("LOW", _DIM),
        "INFO":     _color("INFO", _DIM),
        "PASS":     _color("PASS", _GREEN),
    }

    for cat in categories_seen:
        label = _CAT_LABELS.get(cat, cat.title())
        print(f"  {_color(label, _BOLD)}")

        for f in grouped[cat]:
            icon = _SEV_ICON.get(f.severity, f.severity)
            fix_hint = ""
            if f.fixable:
                fix_hint = f"  {_color('[fixable]', _CYAN)}"
            print(f"    {icon}  {f.message}{fix_hint}")

        print()

    # Summary
    total = len(findings)
    passed = sum(1 for f in findings if f.severity == "PASS")
    issues = total - passed
    fixable = sum(1 for f in findings if f.fixable)

    print(f"  {_color('─' * 58, _DIM)}")

    if issues == 0:
        print(f"  {_color('All checks passed.', _GREEN)}  ({passed} passed)")
    else:
        # Count by severity
        sev_counts: dict[str, int] = {}
        for f in findings:
            if f.severity != "PASS":
                sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        parts = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            count = sev_counts.get(sev, 0)
            if count:
                color = _RED if sev in ("CRITICAL", "HIGH") else _YELLOW if sev == "MEDIUM" else _DIM
                parts.append(_color(f"{count} {sev.lower()}", color))
        print(f"  {issues} issue(s): {', '.join(parts)}  |  {_color(f'{passed} passed', _GREEN)}")

        if fixable > 0:
            print(f"  {_color(f'{fixable} issue(s) can be auto-fixed', _CYAN)} — run {_color('prismor audit --fix', _BOLD)}")

    print()

    if getattr(args, "fix", False) and fixable == 0:
        print(f"  {_color('Nothing to auto-fix:', _DIM)} none of these issues has an automatic fix.")
        print()

    # Apply fixes if requested
    if getattr(args, "fix", False) and fixable > 0:
        print(f"  {_color('Applying fixes...', _BOLD)}")
        print()
        actions = apply_fixes(findings)
        for action in actions:
            print(f"    {_color('FIXED', _GREEN)}  {action}")
        if actions:
            print()
            print(f"  {_color(f'{len(actions)} fix(es) applied.', _GREEN)} Run {_color('prismor audit', _BOLD)} again to verify.")
        else:
            print(f"    {_color('No fixes were applied.', _DIM)}")
        print()

    if _audit_exit:
        raise SystemExit(_audit_exit)
    return


# ── status: one-shot health check (mode, hooks, cloak, latest session) ──
def _cmd_surfaces(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    _print_surfaces(workspace)
    return


def _cmd_spend(args: argparse.Namespace, parser: argparse.ArgumentParser, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import budgets
    if args.spend_command != "status":
        parser.parse_args(["spend", "--help"])
        return
    engine = PolicyEngine(workspace=workspace)
    report = budgets.status(engine.spend_budgets, agent=args.agent or "")
    report["models"] = engine.models
    report["workspace"] = str(workspace.resolve())
    report["modes"] = {r.id: engine._resolve_mode(r) if r.enabled else "disabled" for r in engine.rules
                       if r.category == "spend_limit"}
    if engine.spend_error:
        report["error"] = engine.spend_error
    if args.json:
        emit(report, as_json=True)
        return
    if not report["configured"] and report["models"] is None and not report["error"]:
        print("Spend budgets and allowed models: not configured")
        return
    print(f"Workspace: {report['workspace']}")
    print(f"Modes: {json.dumps(report['modes'], sort_keys=True)}")
    if report["error"]:
        print(f"Unavailable: {report['error']}")
    if report["models"] is not None:
        print(f"Models: allow {report['models'].get('allow', 'any')}, deny {report['models'].get('deny', [])}")
    for b in report["budgets"]:
        per = {"hourly": " per rolling hour", "daily": " per day",
               "weekly": " per week", "monthly": " per month"}.get(b["period"], "")
        head = f"{b['scope']}{' ' + b['match'] if b['match'] else ''}: ${b['limit']:.2f}{per}"
        if "used" in b:
            print(f"  {head}, ${b['used']:.2f} used")
        else:
            print(f"  {head}")
            for t in b.get("top") or []:
                print(f"    {t.get('session') or t.get('seat')}: ${t['used']:.2f}")
    return


def _cmd_rate(args: argparse.Namespace, parser: argparse.ArgumentParser, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import ratelimit
    if args.rate_command != "status":
        parser.parse_args(["rate", "--help"])
        return
    engine = PolicyEngine(workspace=workspace)
    report = ratelimit.status(workspace, engine.rate_limit)
    report["workspace"] = str(workspace.resolve())
    report["policy_layer"] = engine.rate_limit_source
    report["modes"] = {r.id: engine._resolve_mode(r) if r.enabled else "disabled" for r in engine.rules
                       if r.id in {"rate-limit-exceeded", "rate-limit-unavailable"}}
    if engine.rate_limit_error:
        report["error"] = engine.rate_limit_error
    if args.json:
        emit(report, as_json=True)
    elif not report["configured"] and not report["error"]:
        print("Rate limiting: not configured")
    else:
        print(f"Rate limiting: {report.get('limit', 'unavailable')} admissions / 60 seconds")
        print(f"  Workspace: {report['workspace']}")
        print(f"  Modes: {json.dumps(report['modes'], sort_keys=True)}")
        if report["error"]:
            print(f"  Accounting unavailable: {report['error']}")
        for entry in report["identities"]:
            print(f"  {entry['identity'][:12]}: {entry['used']} used, "
                  f"{entry['remaining']} remaining; retry in {entry['retry_after']:.2f}s")
        if not report["identities"]:
            print("  No admissions in the current window")
    return


def _cmd_status(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    if getattr(args, "perf", None):
        from prismor.runtime.store import get_hook_perf
        perf = get_hook_perf(limit=args.perf)
        if args.json:
            print(json.dumps(perf, indent=2))
            return
        print(f"Hook latency, last {perf['calls']} calls ({perf['degraded']} degraded)")
        for r in perf["byAgentEvent"]:
            print(f"  {r['agent']:<10} {r['event']:<18} n={r['calls']:<5} p50={r['p50']}ms p95={r['p95']}ms")
        if perf["slowestStages"]:
            print("Slowest stages (total ms, p95 ms):")
            for r in perf["slowestStages"]:
                print(f"  {r['stage']:<22} {r['totalMs']:>9} {r['p95']:>8}")
        if perf["slowestRules"]:
            print("Slowest rules (total ms, evals, matches, errors):")
            for r in perf["slowestRules"]:
                print(f"  {r['rule']:<34} {r['totalMs']:>9} {r['evals']:>6} {r['matches']:>6} {r['errors']:>5}")
        if perf["ruleErrors"]:
            print("Rules that raised: " + ", ".join(perf["ruleErrors"]))
        return
    if getattr(args, "all", False):
        _print_dashboard(days=getattr(args, "days", 7))
    else:
        _print_status_overview(workspace)
    return


# ── analyze ────────────────────────────────────────────────────────
def _cmd_analyze(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    # Accept `analyze <file>` as shorthand for `analyze --input <file>`.
    if not args.input and getattr(args, "file", None):
        args.input = args.file
    # If no input specified, use most recent session
    if args.input:
        events = load_input_events(args.input, workspace=workspace)
    else:
        # Find most recent session in current workspace
        from prismor.runtime import devlog as _devlog
        sessions = list_sessions(workspace, limit=50)
        if not sessions:
            raise SystemExit("No sessions found in this workspace. Use --input to analyze a file, or run a session first.")
        _sid = _devlog.default_session_id(sessions)
        sessions = [{"sessionId": _sid}]
        session = get_session(workspace, sessions[0]["sessionId"])
        if not session:
            raise SystemExit(f"Could not load session {sessions[0]['sessionId']}")
        events = session.get("events", [])
        if not events:
            print(_color("[analyze]", _CYAN) + f" No events in session {sessions[0]['sessionId']}")
            return

    # The judge is a model call per uncertain event: over three minutes on an
    # 800-event session. Off unless asked, like analyze-history.
    from contextlib import nullcontext
    from prismor.runtime.semantic_guard_v2 import judge_deadline
    with nullcontext() if getattr(args, "semantic", False) else judge_deadline(0):
        result = analyze_events(events, repo_root=repo_root, workspace=workspace)
    if getattr(args, "sarif", False):
        print(json.dumps(format_sarif(result, workspace=workspace), indent=2))
    else:
        emit(result, as_json=args.json, formatter=format_analysis)
    return


# ── analyze-history ────────────────────────────────────────────────
def _cmd_analyze_history(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    return _analyze_history(args, workspace=workspace, repo_root=repo_root)


# ── sessions ───────────────────────────────────────────────────────
def _cmd_sessions_shared(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.enterprise import cli_login
    try:
        shares = cli_login.shared_with_me()
    except RuntimeError as exc:
        raise SystemExit(f"sessions: {exc}")
    emit({"shares": shares}, as_json=args.json, formatter=format_shared_sessions)
    return


def _cmd_sessions(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    if getattr(args, "global_view", False):
        # One shared DB: a single machine-wide query, labelled per session.
        sessions = list_sessions(workspace, args.limit, all_workspaces=True)
        for s in sessions:
            s["_workspace"] = s.get("workspacePath") or ""
    else:
        sessions = list_sessions(workspace, args.limit)
    if getattr(args, "findings_only", False):
        sessions = [s for s in sessions if s.get("findingsCount", 0) > 0]
        # Sort by risk score (highest first)
        sessions.sort(key=lambda s: s.get("riskScore", 0), reverse=True)
        # Enrich with actual findings for display
        for s in sessions:
            ws = Path(s.get("_workspace", s.get("workspacePath", str(workspace))))
            full = get_session(ws, s["sessionId"])
            if full:
                s["findings"] = full.get("findings", [])
    from prismor.runtime.token_usage import sessions_cost
    costs = sessions_cost(workspace, [s["sessionId"] for s in sessions])
    for s in sessions:
        s["cost"] = costs[s["sessionId"]]
    _payload: Dict[str, Any] = {"sessions": sessions}
    if not sessions and not getattr(args, "global_view", False):
        _payload["hint"] = _sessions_elsewhere_hint(workspace)
    emit(_payload, as_json=args.json, formatter=format_sessions)
    return


def _cmd_session(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    # Accept `session <id>` as shorthand for `session --session-id <id>`.
    session_id = args.session_id or getattr(args, "session_id_pos", None)
    if not session_id:
        raise SystemExit("session: --session-id or a positional session id is required")
    if session_id == "share":
        raise SystemExit(_session_share_cmd(args, workspace))
    # A console link (or --remote) reads any session in the org, from any
    # agent, as markdown an agent can take as context.
    if getattr(args, "remote", False) or "://" in session_id:
        from prismor.runtime.enterprise import cli_login
        try:
            print(cli_login.fetch_session(session_id, limit=getattr(args, "limit", None)))
        except RuntimeError as exc:
            raise SystemExit(f"session: {exc}")
        return
    from prismor.runtime import devlog
    session_id = devlog.resolve_session_id(session_id)
    if getattr(args, "changes", False):
        emit(devlog.changes(session_id), as_json=args.json, formatter=devlog.format_changes)
        return
    session = get_session(workspace, session_id)
    if session is None:
        raise SystemExit(f"Session not found: {session_id}")
    from prismor.runtime.token_usage import session_context, session_cost
    session["cost"] = session_cost(workspace, session_id)
    session["context"] = session_context(session_id)
    emit(session, as_json=args.json, formatter=format_session)
    return


def _cmd_explain(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.explain_event import explain, explain_last, format_explain
    ws = Path(args.workspace).resolve() if getattr(args, "workspace", None) else Path.cwd()
    try:
        if args.event is not None and not args.session_id:
            raise LookupError("--event needs a session id")
        info = explain(ws, args.session_id, args.event) if args.session_id else explain_last(ws)
    except LookupError as exc:
        print(f"prismor explain: {exc}", file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(info, indent=2, default=str) if args.json else format_explain(info))
    return


def _cmd_traces(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import traces
    raise SystemExit(traces.run(workspace, all_workspaces=args.global_view, limit=args.limit))


def _cmd_rca(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import devlog
    if args.command == "rca" and args.blocks:
        emit(devlog.friction(None, args.days), as_json=args.json, formatter=devlog.format_stops)
    elif args.command == "rca":
        sid = (devlog.resolve_session_id(args.session_id) if args.session_id
               else devlog.default_session_id(list_sessions(workspace, 50)))
        if not sid:
            raise SystemExit("rca: " + (_sessions_elsewhere_hint(workspace)
                                        or "no sessions recorded yet")
                             + ("; or pass a session id: prismor rca <session-id>"
                                if _sessions_elsewhere_hint(workspace) else ""))
        emit(devlog.rca(sid), as_json=args.json, formatter=devlog.format_rca)
    elif args.command == "blame":
        path, _, line = args.target.rpartition(":") if re.search(r":\d+$", args.target) else (args.target, "", "")
        emit(devlog.blame(path, int(line) if line else None), as_json=args.json, formatter=devlog.format_blame)
    else:
        from prismor.runtime.store import canonical_workspace_path
        ws = None if args.all else canonical_workspace_path(workspace)
        emit(devlog.friction(ws, args.days), as_json=args.json, formatter=devlog.format_friction)
    return


# ── tokens ─────────────────────────────────────────────────────────
def _cmd_tokens(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    if getattr(args, "session", None):
        from prismor.runtime.token_usage import session_cost
        payload = {"sessionId": args.session, **session_cost(workspace, args.session)}
        emit(payload, as_json=args.json, formatter=format_session_tokens)
        return
    show_all = getattr(args, "all", False)
    if args.by or args.since or args.until:
        from prismor.runtime.token_usage import token_breakdown
        try:
            payload = token_breakdown(args.by or "day", since=args.since, until=args.until,
                                      workspace=None if show_all else workspace)
        except ValueError as exc:
            print(f"prismor tokens: {exc}", file=sys.stderr)
            sys.exit(2)
        payload["scope"] = "all workspaces" if show_all else "this workspace"
        emit(payload, as_json=args.json, formatter=format_token_breakdown)
        return
    from prismor.runtime.token_usage import token_stats
    payload = token_stats(None if show_all else workspace, hours=args.hours)
    payload.update(hours=args.hours, scope="all workspaces" if show_all else "this workspace")
    emit(payload, as_json=args.json, formatter=format_tokens)
    return


# ── install-hooks ──────────────────────────────────────────────────
def _cmd_install_hooks(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    try:
        results = install_hooks(
            repo_root=repo_root,
            workspace=workspace,
            agent=args.agent,
            scope=args.scope,
            mode=args.mode,
            portable=getattr(args, "portable", False),
        )
    except (HookConfigError, OSError) as exc:
        print(f"prismor install-hooks: {exc}\nNothing was changed. Fix or remove that file, then run it again.", file=sys.stderr)
        raise SystemExit(1)
    register_workspace(workspace)
    for item in results:
        if item.get("loadWarning"):
            print(f"Wrote {item['agent']} hooks at {item['configPath']}, but they are NOT active: {item['loadWarning']}")
        else:
            print(f"Installed {item['agent']} hooks at {item['configPath']}")
        for path in item.get("accountPaths") or []:
            print(f"  also for another account: {path}")
        for problem in item.get("accountErrors") or []:
            print(f"  NOT installed for another account: {problem}", file=sys.stderr)
    if getattr(args, "portable", False):
        print("Portable: the hook finds `prismor` at run time, so this file is safe to commit. "
              "Install prismor in the cloud environment's setup script.")
    _print_codex_trust_note([item["agent"] for item in results], workspace)
    if any(item["agent"] == "copilot" for item in results):
        _cp_line = copilot_trust_line(workspace)
        if _cp_line:
            print(f"  {_cp_line}")
        if args.scope == "project" and not getattr(args, "portable", False):
            # The Copilot cloud agent runs a committed .github/hooks/*.json in
            # its own sandbox, where this machine's interpreter path is absent.
            print("  .github/hooks/prismor.json points at this machine's Python. Do not commit it: "
                  "the Copilot cloud agent would run it where that path does not exist. "
                  "For a committed copy, run install-hooks --portable.")
    _note_scope_precedence(workspace, args.scope, [item["agent"] for item in results])
    _print_no_password_notice()
    return


# ── uninstall-hooks ────────────────────────────────────────────────
def _cmd_uninstall_hooks(args: argparse.Namespace, workspace: Path, repo_root: Path, **_: Any) -> Any:
    if args.scope == "system":
        from prismor.runtime import system_install as _sys
        if (why := _sys.check_supported()):
            sys.stderr.write(f"prismor uninstall-hooks --scope system: {why}\n")
            raise SystemExit(1)
    elif not sys.stdin.isatty():
        sys.stderr.write(
            "prismor uninstall-hooks needs a terminal. Run it yourself, not through an agent.\n"
        )
        raise SystemExit(2)
    results = uninstall_hooks(
        repo_root=repo_root,
        workspace=workspace,
        agent=args.agent,
        scope=args.scope,
    )
    if args.scope == "system" and args.agent == "all":
        from prismor.runtime import system_install as _sys
        _sys.remove_sync_schedule()
    for item in results:
        path = str(item["configPath"]).replace(str(Path.home()), "~")
        if item["removed"]:
            print(f"\n  {_color('✓', _GREEN)} Removed {_color(item['agent'], _BOLD)} hooks")
            print(f"    {_color(path, _DIM)}")
            if item.get("cloakRemoved"):
                print(f"    {_color('Cloaking hooks removed too: secrets are no longer protected.', _YELLOW)}")
                print(f"    Re-enable:  {_color('prismor cloak install', _CYAN)}")
        else:
            print(f"\n  {_color('–', _DIM)} No Prismor hooks found for {_color(item['agent'], _BOLD)}")
            print(f"    {_color(path, _DIM)}")
        for problem in item.get("accountErrors") or []:
            print(f"    {_color('Not removed for another account:', _YELLOW)} {problem}")
        remaining = item.get("remainingEntries") or []
        if remaining:
            print(f"    {_color('Note:', _YELLOW)} Non-hook Prismor entries still remain in {path}:")
            for entry_desc in remaining:
                print(f"      - {entry_desc}")
            print(f"    Remove them from {path} if you want to clear all Prismor settings.")
    _warn_other_scope_hooks(workspace, args.scope, [item["agent"] for item in results], installed=False)
    _warn_enrolled_self_heal(workspace, args.scope, [item["agent"] for item in results])
    return


# ── mcp-gateway (single MCP connector for all downstream servers) ──
def _cmd_mcp_gateway(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    register_workspace(workspace)
    _cfg = _identity_from_args(args)
    if _cfg:
        from prismor.runtime.identity_token import set_server_config
        set_server_config(_cfg)
        sys.stderr.write(f"[prismor-gateway] identity: {_cfg['mode']} — tokens from {_cfg['issuer']} "
                         f"via PRISMOR_IDENTITY_TOKEN_FILE / PRISMOR_IDENTITY_TOKEN\n")
    from prismor.runtime.mcp_gateway import run_gateway, GatewayConfigError
    try:
        sys.exit(run_gateway(args, workspace))
    except GatewayConfigError as exc:
        sys.stderr.write(f"[prismor] {exc}\n")
        sys.exit(2)


# ── acp (Agent Client Protocol stdio proxy for Zed/JetBrains agents) ──
def _cmd_acp(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    register_workspace(workspace)
    from prismor.runtime.acp_proxy import run_acp
    sys.exit(run_acp(args, workspace))


# ── hook-dispatch (called by IDE hooks) ────────────────────────────
def _cmd_hook_dispatch(args: argparse.Namespace, workspace: Path, repo_root: Path, ws_value: Optional[str], **_: Any) -> Any:
    return _hook_dispatch.run(args, workspace, repo_root, ws_value, _HOOK_T0)


# ── sandbox ────────────────────────────────────────────────────────
def _cmd_sandbox(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    import shlex
    from prismor.runtime import sandbox as _sandbox
    engine = PolicyEngine(workspace=workspace)
    cfg = _sandbox.effective_config(getattr(engine, "sandbox_config", {}))
    subcmd = getattr(args, "sandbox_command", None) or "status"
    _engine_names = {"seatbelt": "Seatbelt (macOS)", "bubblewrap": "bubblewrap (Linux)",
                     "landlock": "Landlock (Linux, bubblewrap unavailable)"}

    def _short(path: Any) -> str:
        return str(path).replace(str(Path.home()), "~", 1)

    def _pin_note() -> None:
        pin = _sandbox.claude_pin(workspace)
        if pin:
            from prismor.runtime.hooks import hook_mode
            scope = "user" if pin[1].parent.parent == Path.home() else "project"
            mode = hook_mode("claude", "global" if scope == "user" else scope, workspace)
            print(_color(f"  Claude Code sessions here do not use this setting: {_short(pin[1])} pins them "
                         f"to {_short(pin[0])} (env.PRISMOR_WORKSPACE).\n"
                         f"  Change it there:  prismor sandbox --workspace {shlex.quote(pin[0])} {'on' if subcmd == 'on' else 'off'}\n"
                         "  Or reinstall the hook, so each session uses its own folder:  prismor install-hooks "
                         f"--agent claude --scope {scope} --mode {mode if mode in ('observe', 'enforce') else 'enforce'}",
                         _YELLOW))

    if subcmd in ("run", "try"):
        # `run` is what the hook rewrite calls: the command arrives on fd 3
        # as a heredoc. People pass it after `--` instead.
        pieces = list(getattr(args, "sandbox_args", None) or [])
        if pieces[:1] == ["--"]:
            pieces = pieces[1:]
        if pieces:
            cmd = pieces[0] if len(pieces) == 1 else shlex.join(pieces)
        else:
            cmd = _sandbox.read_command_fd()
        if not cmd.strip():
            sys.stderr.write(f"error: command required (prismor sandbox {subcmd} -- <command>)\n")
            raise SystemExit(2)
        if subcmd == "try":
            _st = _sandbox.backend_status()
            sys.stderr.write(_color("[prismor] sandbox ", _BOLD)
                             + f"{_engine_names.get(_st['engine'], 'unavailable')}: "
                             + _sandbox.describe(cfg) + "\n")
        exit_code = _sandbox.run(cmd, root=workspace, config=cfg, engine=engine,
                                 wait=subcmd == "try")
        if subcmd == "try" and exit_code == _sandbox.REFUSED:
            pass  # refuse() already said nothing ran and why
        elif subcmd == "try" and exit_code != 0:
            sys.stderr.write(_color("[prismor] ", _YELLOW) + f"exited {exit_code} inside the sandbox. "
                             "An \"Operation not permitted\" above means it touched a path the "
                             "sandbox does not allow: add it to settings.sandbox.writable, or "
                             "see docs/sandbox.md for rings.\n")
        raise SystemExit(exit_code)

    report = _sandbox.status_report(cfg, egress_enabled=bool(getattr(engine.egress, "enabled", False)))
    engine_st = report["engine"]
    engine_name = _engine_names.get(engine_st.get("engine"), "none")

    if subcmd == "status":
        if getattr(args, "json", False):
            print(json.dumps(report, indent=2))
            return
        ctl = report["controls"]
        colour = {"enforced": _GREEN, "open": _YELLOW, "unavailable": _RED,
                  "off": _YELLOW, "observe": _YELLOW}
        # Off or observe: the limits are what enforce would apply, not what happens now.
        would = "" if _sandbox.enforcing(cfg) else "when enforced, "
        on = (f"on ({report['mode']})" if report["enabled"] else "off")
        print()
        print(f"  {_color('PRISMOR', _BOLD)}  sandbox status")
        print(f"  {_color('─' * 50, _DIM)}")
        print()
        print(f"  {_color('Workspace:', _GREEN)}    {_short(workspace)}")
        print(f"  {_color('Sandbox:', _GREEN)}      {on}")
        print(f"  {_color('Policy:', _GREEN)}       {_policy_layers(engine, workspace)}")
        if engine.project_policy_ignored:
            print(_color(f"                {_short(engine.project_policy_ignored)} is ignored: this is a system "
                         "install, and its policy does not set settings.allow_project_policy", _YELLOW))
        _pin_note()
        if report["nested"]:
            print(f"  {_color('Engine:', _YELLOW)}       not used: this runs inside an outer sandbox")
            if report["enabled"] and report["mode"] == "enforce":
                print(f"  {_color('Outer:', _YELLOW)}        " + (
                    "trusted: shell commands run without Prismor confinement"
                    if report["outer"] == "trust" else
                    "refused: shell commands are blocked (see docs/sandbox.md)"))
            # Ring, files and network below describe limits Prismor is not applying.
            print()
            return
        if engine_st["available"]:
            print(f"  {_color('Engine:', _GREEN)}       {engine_name}")
        else:
            print(f"  {_color('Engine:', _RED)}       unavailable — {engine_st.get('error')}")
            if report["enabled"] and report["mode"] == "enforce":
                print(_color("                agent shell commands are blocked until the engine "
                             "works, or you run `prismor sandbox off`", _RED))
        if report.get("ring") is not None:
            print(f"  {_color('Ring:', _GREEN)}         {report['ring']} ({report['ring_label']})")
        writes = ("tmp only" if report["workspace_mount"] == "ro"
                  else "project, tmp, package caches")
        extra = f" + {', '.join(report['writable'])}" if report["writable"] else ""
        print(f"  {_color('Files:', colour[ctl['files']])}        {ctl['files']} — {would}writes: {writes}{extra}")
        hidden = f" + {', '.join(report['hide'])}" if report["hide"] else ""
        print(f"  {_color('Credentials:', colour[ctl['credentials']])}  {ctl['credentials']} — "
              f"{would}cloud, registry and Prismor key stores hidden{hidden}")
        net = report["network"]
        if net == "proxy":
            if not report["egress_allowlist"]:
                allow = "egress allowlist off, so HTTP(S) reaches any host"
            elif engine.egress.effective_mode(
                    "off-allowlist", None, default_mode=getattr(engine, "default_mode", "observe"),
                    device_mode=getattr(engine, "device_mode", None)) != "enforce":
                allow = "egress allowlist in observe mode, so off-list hosts are logged, not blocked"
            else:
                allow = "egress allowlist on"
            ports = ", ".join(str(p) for p in report["direct_ports"])
            net_line = f"HTTP(S) through the proxy ({allow})" + (f"; direct ports {ports}" if ports else "")
        else:
            net_line = {"none": "no network", "open": "open, not restricted"}[net]
        print(f"  {_color('Network:', colour[ctl['network']])}      {ctl['network']} — {would}{net_line}")
        if report["legacy_keys"]:
            print(_color(f"  Ignored:      {', '.join(report['legacy_keys'])} "
                         "(Docker-only settings, no longer used)", _DIM))
        print()
        return

    if subcmd in ("on", "off"):
        from prismor.runtime.egress_cli import _org_managed_hint

        want = subcmd == "on"
        if want and not _sandbox.supported():
            sys.stderr.write(
                f"prismor sandbox on: no OS sandbox exists for {sys.platform} (macOS and "
                "Linux only). Nothing was changed; commands keep running as before, "
                "with policy screening, egress and cloaking in force.\n")
            raise SystemExit(1)
        if not want and not sys.stdin.isatty():
            # Turning containment off is a person's call: an agent's shell has
            # no terminal. An open `prismor unlock` window also counts.
            from prismor.runtime import unlock as _unlock
            if not _unlock.is_open(workspace):
                sys.stderr.write(
                    "prismor sandbox off needs a terminal. Run it yourself, not through an "
                    "agent (or open a window first with `prismor unlock`).\n")
                raise SystemExit(2)
        from prismor.runtime.egress_cli import _policy_path
        _file = _policy_path(workspace)
        _before = _file.read_bytes() if _file.exists() else None
        path = _sandbox.set_enabled(workspace, want)
        # This file is one layer. A system install or the org's signed policy can
        # decide the sandbox instead, and then "sandbox on" here means nothing.
        after = PolicyEngine(workspace=workspace)
        if _sandbox.enforcing(_sandbox.effective_config(after.sandbox_config)) != want:
            if _before is None:
                _file.unlink()
            else:
                _file.write_bytes(_before)
            if after.project_policy_ignored:
                from prismor.runtime import system_install
                why = ("this is a system install, and it ignores project policy files. An admin can set "
                       f"settings.sandbox in {system_install.policy_home() / 'policy.yaml'}, or set "
                       "settings.allow_project_policy: true there to let projects choose")
            elif after.remote_policy_meta:
                why = "your organization's policy sets the sandbox for this workspace. Ask an admin to change it"
            else:
                why = "another policy layer sets it"
            sys.stderr.write(f"prismor sandbox {subcmd}: no effect in {_short(workspace)}, so nothing was "
                             f"changed: {why}.\n  Policy in effect: {_policy_layers(after, workspace)}\n")
            raise SystemExit(1)
        # The hook keeps this in step on every call; doing it here too makes
        # the next command sandboxed rather than the one after.
        _sandbox.set_index_entry(str(workspace), _sandbox.runner(workspace)
                                 if want and _sandbox.decloak_wraps(str(workspace)) else None)
        state = _color("on", _GREEN) if want else _color("off", _YELLOW)
        print(f"sandbox {state} for {_short(workspace)}  ({path})")
        if workspace.resolve() == Path.home().resolve():
            print(_color("  this is your user policy: it applies in every folder that has no sandbox "
                         "setting of its own", _DIM))
        elif not want and _sandbox.enforcing(_sandbox.effective_config(
                PolicyEngine(workspace=Path.home()).sandbox_config)):
            print(_color("  this folder only: your user policy keeps it on elsewhere. To turn that off too:  "
                         "prismor sandbox --workspace ~ off", _DIM))
        _pin_note()
        if not want:
            print(_color("commands now run unconfined. Policy screening, egress "
                         "and cloaking are unaffected.", _DIM))
        elif not engine_st["available"]:
            print(_color(f"the sandbox cannot start here ({engine_st.get('error')}): agent shell "
                         "commands are blocked until it can, or until you run `prismor sandbox off`.",
                         _YELLOW))
        else:
            print(f"  {engine_name} · {_sandbox.describe({**cfg, 'enabled': True})}")
            if report["network"] == "proxy" and not report["egress_allowlist"]:
                print(_color("  egress allowlist is off, so HTTP(S) may reach any host. To hold "
                             "commands to an allowlist: prismor egress enable, then prismor egress mode enforce", _DIM))
        _org_managed_hint(workspace)
        return

    if subcmd == "check":
        if getattr(args, "stray", None):
            sys.stderr.write(
                "prismor sandbox check takes no command: it checks that the OS sandbox can start.\n"
                "  Run a command in the sandbox:   prismor sandbox try -- <command>\n"
                "  Pre-check it against policy:    prismor check '<command>'\n")
            raise SystemExit(2)
        if engine_st["available"]:
            print(_color("PASS", _GREEN) + f"  {engine_name} is available")
            return
        print(_color("FAIL", _RED) + f"  no native sandbox: {engine_st.get('error')}")
        raise SystemExit(1)

    raise SystemExit(f"Unsupported sandbox command: {subcmd}")


# ── setup ──────────────────────────────────────────────────────────
def _cmd_setup(args: argparse.Namespace, repo_root: Path, **_: Any) -> Any:
    from prismor.runtime.setup_wizard import run_wizard, run_non_interactive
    target = Path(getattr(args, "target", None) or ".").resolve()
    if getattr(args, "system", False):
        from prismor.runtime.setup_wizard import run_system_install
        agents_str = getattr(args, "agents", None)
        rules_str = getattr(args, "enforce_rules", None)
        run_system_install(
            repo_root=repo_root,
            mode=getattr(args, "mode", None) or os.environ.get("PRISMOR_MODE", "observe"),
            agents=[a.strip() for a in agents_str.split(",")] if agents_str else None,
            enforce_rules=[r.strip() for r in rules_str.split(",") if r.strip()] if rules_str else None,
            recommended=bool(getattr(args, "recommended", False)),
            wsl=getattr(args, "wsl", None),
        )
        return
    scope = getattr(args, "scope", None) or os.environ.get("PRISMOR_SCOPE", "project")
    if scope not in ("project", "global"):
        scope = "project"
    non_interactive = getattr(args, "non_interactive", False) or not sys.stdin.isatty()
    # A bare `prismor setup` from an agent's shell has no TTY for the wizard.
    # Installing log-only defaults there looks like success but protects
    # nothing, so hand the agent the wizard's questions to put to the user.
    # Any explicit choice (flag or env) means someone already decided.
    chose = any(getattr(args, k, None) not in (None, False) for k in (
        "non_interactive", "mode", "agents", "enforce_rules", "recommended", "judge", "scope",
    )) or getattr(args, "cloak", None) is not None or any(os.environ.get(k) for k in ("PRISMOR_MODE", "PRISMOR_CLOAK", "PRISMOR_SCOPE"))
    from prismor.runtime.setup_wizard import running_under_agent, print_agent_questions
    if not sys.stdin.isatty() and not chose and running_under_agent():
        print_agent_questions(target)
        return
    if non_interactive:
        mode = getattr(args, "mode", None) or os.environ.get("PRISMOR_MODE", "observe")
        agents_str = getattr(args, "agents", None)
        agents = [a.strip() for a in agents_str.split(",")] if agents_str else None
        cloak_flag = getattr(args, "cloak", None)
        cloak = (
            cloak_flag
            if cloak_flag is not None
            else os.environ.get("PRISMOR_CLOAK", "").lower() in {"1", "true", "yes", "on"}
        )
        rules_str = getattr(args, "enforce_rules", None)
        enforce_rules = [r.strip() for r in rules_str.split(",") if r.strip()] if rules_str else None
        run_non_interactive(
            target, mode=mode, agents=agents, cloak=cloak, scope=scope,
            enforce_rules=enforce_rules,
            recommended=bool(getattr(args, "recommended", False)),
            judge=(getattr(args, "judge", None) or os.environ.get("PRISMOR_JUDGE", ""),
                   getattr(args, "judge_model", None) or os.environ.get("PRISMOR_JUDGE_MODEL", "")),
        )
    elif getattr(args, "scope", None) == "global":
        # Explicit `--scope global` skips the TUI scope step and guards the
        # whole machine directly — the recommended install for an enrolled
        # device (no unguarded directories).
        det_agents = None
        run_non_interactive(target, scope="global", agents=det_agents)
    else:
        run_wizard(target)
    _print_no_password_notice()

    backfill = getattr(args, "backfill", None)
    _offer_transcript_backfill(
        workspace=target,
        repo_root=repo_root,
        choice=backfill,
        interactive=not non_interactive,
    )
    return


# ── iam ────────────────────────────────────────────────────────────
def _cmd_iam(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.iam import (
        load_iam_config as _load_iam,
        get_active_agent_id as _get_agent_id,
        list_agent_ids as _list_agent_ids,
        resolve_agent_profile as _resolve_profile,
        format_iam_profile_box as _fmt_iam,
        check_iam as _check_iam_cmd,
        init_global_iam as _init_global_iam,
        init_project_iam as _init_project_iam,
        LOAD_ERROR as _IAM_LOAD_ERROR,
    )
    subcmd = getattr(args, "iam_subcommand", None)

    if subcmd == "init":
        scope = getattr(args, "scope", "global")
        if scope == "project":
            path = _init_project_iam(workspace)
        else:
            path = _init_global_iam()
        print(f"Created IAM config: {path}")
        print("Edit it to define your agent identities, then set PRISMOR_AGENT_ID=<name>.")
        return

    cfg = _load_iam(workspace)  # says on stderr which file is broken, if one is
    agent_ids = _list_agent_ids(cfg)

    if subcmd == "list" or subcmd is None:
        active = _get_agent_id()
        print(f"\n  {_color('PRISMOR', _BOLD)}  agent identities\n")
        if cfg.get(_IAM_LOAD_ERROR):
            print(f"  {_color('Not readable:', _RED)} {safe_text(cfg[_IAM_LOAD_ERROR])}")
            print("  Fix that file. Until then, callers with an identity may only read files.\n")
            for aid in agent_ids:
                print(f"  {_color(aid, _CYAN)}")
            raise SystemExit(1)
        if not agent_ids:
            print(f"  {_color('No agents defined.', _DIM)}")
            print(f"  Run: prismor iam init\n")
            return
        for aid in agent_ids:
            marker = _color(" ← active", _GREEN) if aid == active else ""
            print(f"  {_color(aid, _CYAN)}{marker}")
        if not active:
            print(f"\n  {_color('Tip:', _DIM)} set PRISMOR_AGENT_ID=<name> to activate a profile.")
        print()
        return

    if subcmd == "show":
        agent_id = getattr(args, "agent_id", None)
        if not agent_id:
            sys.stderr.write("error: agent_id is required for 'iam show'\n")
            raise SystemExit(1)
        profile = _resolve_profile(agent_id, cfg)
        if profile is None:
            sys.stderr.write(f"error: agent '{agent_id}' not found in IAM config\n")
            raise SystemExit(1)
        print(_fmt_iam(agent_id, profile))
        return

    if subcmd == "check":
        agent_id = getattr(args, "agent_id", None)
        check_type = getattr(args, "type", "command")
        check_value = getattr(args, "value", None)
        if not agent_id or not check_value:
            sys.stderr.write("error: agent_id and --value are required for 'iam check'\n")
            raise SystemExit(1)

        profile = _resolve_profile(agent_id, cfg)
        if profile is None:
            sys.stderr.write(f"error: agent '{agent_id}' not found in IAM config\n")
            raise SystemExit(1)

        if check_type == "command":
            event_under_test = {"type": "shell", "command": check_value}
        elif check_type == "read":
            event_under_test = {"type": "file_read", "path": check_value}
        elif check_type == "write":
            event_under_test = {"type": "file_write", "path": check_value}
        elif check_type == "network":
            event_under_test = {"type": "network", "url": check_value}
        else:
            event_under_test = {"type": "shell", "command": check_value}

        import os as _os
        old_val = _os.environ.get("PRISMOR_AGENT_ID")
        _os.environ["PRISMOR_AGENT_ID"] = agent_id
        try:
            finding = _check_iam_cmd(workspace=workspace, event=event_under_test)
        finally:
            if old_val is None:
                _os.environ.pop("PRISMOR_AGENT_ID", None)
            else:
                _os.environ["PRISMOR_AGENT_ID"] = old_val

        if finding:
            print(_color("BLOCK", _RED) + safe_text(f"  [{finding['severity']}] {finding['title']}"))
            print(f"  {safe_text(finding.get('evidence', ''))}")
            raise SystemExit(2)
        else:
            print(_color("ALLOW", _GREEN) + f"  agent '{agent_id}' may perform: {check_type} {check_value}")
        return

    return


# ── agents ─────────────────────────────────────────────────────────
def _cmd_agents(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.agents import (
        list_agents as _list_agents,
        resolve_agent_control as _resolve_agent_ctl,
        upsert_agent as _upsert_agent,
        format_agent_table as _fmt_agent_table,
    )
    subcmd = getattr(args, "agents_subcommand", None)

    if subcmd == "list" or subcmd is None:
        # Merge org controls (from the cached verified policy) so the table
        # shows org-pushed pauses, not just local ones.
        _remote_ctl = None
        try:
            from prismor.runtime.enterprise import remote_policy as _rp
            _pol = _rp.verify_and_load()
            _remote_ctl = ((_pol or {}).get("settings") or {}).get("agent_controls")
        except Exception:
            _remote_ctl = None
        agents = _list_agents(workspace, remote_controls=_remote_ctl)
        print(f"\n  {_color('PRISMOR', _BOLD)}  named agents\n")
        print(_fmt_agent_table(agents))
        print()
        return

    if subcmd == "show":
        agent_name_arg = getattr(args, "agent_name", None)
        if not agent_name_arg:
            sys.stderr.write("error: agent name required for 'agents show'\n")
            raise SystemExit(1)
        # Same org merge as `list`: without it an org observe pin printed as
        # the local mode while the runtime enforced nothing (#256).
        _remote_ctl = None
        try:
            from prismor.runtime.enterprise import remote_policy as _rp
            _pol = _rp.verify_and_load()
            _remote_ctl = ((_pol or {}).get("settings") or {}).get("agent_controls")
        except Exception:
            _remote_ctl = None
        ctl = _resolve_agent_ctl(agent_name_arg, workspace, remote_controls=_remote_ctl)
        _origin = "org" if ctl.org_mode else "local" if ctl.mode else "hook/device"
        print(f"\n  name:        {ctl.name}")
        print(f"  framework:   {ctl.framework or '(unknown)'}")
        print(f"  enabled:     {'yes' if ctl.enabled else _color('NO (paused)', _RED)}")
        print(f"  mode:        {ctl.mode or '(global)'}  ({_origin})")
        print(f"  iam_profile: {ctl.iam_profile or '(none)'}")
        print(f"  last_seen:   {ctl.last_seen or '(never)'}")
        print()
        return

    if subcmd == "set":
        agent_name_arg = getattr(args, "agent_name", None)
        if not agent_name_arg:
            sys.stderr.write("error: agent name required for 'agents set'\n")
            raise SystemExit(1)
        fields = {}
        if getattr(args, "enabled", False):
            fields["enabled"] = True
        if getattr(args, "disabled", False):
            fields["enabled"] = False
        mode_val = getattr(args, "mode", None)
        if mode_val:
            fields["mode"] = mode_val
        iam_val = getattr(args, "iam_profile", None)
        if getattr(args, "clear_iam_profile", False):
            # PowerShell 5.1 drops an empty-string argument, so `--iam-profile ""` cannot clear.
            fields["iam_profile"] = None
        elif iam_val is not None:
            fields["iam_profile"] = iam_val or None
        if not fields:
            sys.stderr.write("error: specify at least one of --enabled, --disabled, --mode, --iam-profile, --clear-iam-profile\n")
            raise SystemExit(1)
        # The name becomes a YAML key and shows up in paths and logs.
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", agent_name_arg)
                or ".." in agent_name_arg):
            sys.stderr.write(f"error: invalid agent name {agent_name_arg!r}: use letters, digits, '.', '_' and '-' "
                             "(no path separators or '..')\n")
            raise SystemExit(2)
        if fields.get("iam_profile"):
            _known = _list_agent_ids_for_check(workspace)
            if fields["iam_profile"] not in _known:
                sys.stderr.write(
                    f"error: IAM profile {fields['iam_profile']!r} is not defined "
                    f"(known: {', '.join(_known) or 'none'}). Define it in iam.yaml (prismor iam init) first.\n")
                raise SystemExit(2)
        ctl = _upsert_agent(agent_name_arg, workspace, **fields)
        print(f"Updated '{agent_name_arg}': enabled={ctl.enabled}, mode={ctl.mode or '(global)'}, iam_profile={ctl.iam_profile or '(none)'}")
        return

    return


# ── sweep ──────────────────────────────────────────────────────────
def _cmd_sweep(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.sweep import (
        scan, report_findings, redact, restore, clean, show_vault,
        _vault_exists, _prompt_passphrase, info as sweep_info,
        ok as sweep_ok, warn as sweep_warn,
    )

    def _need_passphrase(confirm: bool = False) -> str:
        """Wrap _prompt_passphrase with a clean error when no TTY is
        available. Prevents an unhandled RuntimeError traceback in
        CI / hook contexts."""
        try:
            return _prompt_passphrase(confirm=confirm)
        except (KeyboardInterrupt, EOFError):
            sys.stderr.write("\n" + _color("[sweep] ", _RED) + "Cancelled. No files were changed.\n")
            raise SystemExit(1)
        except RuntimeError as exc:
            sys.stderr.write(
                _color("[sweep] ", _RED)
                + f"{exc}\n"
                + "        Set the PRISMOR_SWEEP_PASS environment variable\n"
                + "        (non-interactive) or re-run from a terminal.\n"
            )
            raise SystemExit(1)

    if getattr(args, "stop_hook", False):
        from prismor.runtime.sweep import stop_hook_message
        try:
            message = stop_hook_message(json.loads(sys.stdin.read() or "{}"))
        except Exception as exc:
            message = f"Prismor: the transcript could not be checked for secrets ({exc.__class__.__name__})."
        if message:
            print(json.dumps({"systemMessage": message}))
        return

    if (getattr(args, "show_vault", False) or getattr(args, "restore", False)) and not _vault_exists():
        sys.stderr.write(_color("[sweep] ", _RED) + "No vault found: nothing has been redacted on this machine.\n")
        raise SystemExit(1)

    # Show vault contents
    if getattr(args, "show_vault", False):
        passphrase = _need_passphrase()
        show_vault(passphrase)
        return

    # Restore mode
    if getattr(args, "restore", False):
        passphrase = _need_passphrase()
        restore(passphrase, target_file=getattr(args, "file", None), all_entries=getattr(args, "all", False))
        return

    # Merge positional paths + --dirs
    custom_dirs = (getattr(args, "paths", None) or []) + (getattr(args, "dirs", None) or [])
    custom_dirs = custom_dirs or None

    # Scan first (needed for redact, clean, and dry-run)
    findings = scan(custom_dirs=custom_dirs)
    if not findings:
        report_findings(findings)
        return
    weak = getattr(args, "include_weak", False)

    # Clean mode (delete residue files)
    if getattr(args, "clean", False):
        report_findings(findings)
        print()
        sweep_info("Passphrase required to authorize deletion and update vault.")
        if _vault_exists():
            passphrase = _need_passphrase()
        else:
            passphrase = _need_passphrase(confirm=True)
        clean(findings, passphrase, include_weak=weak)
        return

    # Redact mode
    if getattr(args, "redact", False):
        purge = getattr(args, "purge", False)
        if purge:
            sweep_warn("Purge mode — secrets will be redacted with NO vault backup.")
            report_findings(findings)
            print()
            passphrase = ""
        elif _vault_exists():
            report_findings(findings)
            print()
            sweep_info("Passphrase required to update the vault.")
            passphrase = _need_passphrase()
        else:
            report_findings(findings)
            print()
            sweep_info("First-time vault setup — creating encrypted vault for secret recovery.")
            passphrase = _need_passphrase(confirm=True)

        count = redact(findings, passphrase, purge=purge, include_weak=weak)
        if count:
            print()
            sweep_ok(f"Redacted {count} secret(s)")
        return

    # Default: dry-run scan and report
    report_findings(findings)
    print()
    sweep_warn("Dry run — no files modified. Use --redact or --clean to take action.")
    return


# ── cloak ──────────────────────────────────────────────────────────
def _cmd_cloak(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.cloaking import (
        install as cloak_install,
        uninstall as cloak_uninstall,
        status as cloak_status,
        hermes_install,
        hermes_uninstall,
        hermes_status,
        add_env_secrets,
        add_secret,
        list_secrets,
        remove_secret,
        secrets_dir,
    )

    sub = getattr(args, "cloak_command", None)

    if sub == "install":
        cloak_agent = getattr(args, "agent", "claude")
        if cloak_agent in ("claude", "all"):
            result = cloak_install(
                workspace=workspace,
                scope=args.scope,
                enable_userprompt_guard=not args.no_userprompt_guard,
                enable_secret_guard=not args.no_secret_guard,
                enable_read_guard=not args.no_read_guard,
                enable_env_guard=not args.no_env_guard,
                enable_sweep_on_stop=args.sweep_on_stop,
                enable_exec_wrap=args.exec_wrap,
            )
            print(f"Installed Claude Code cloaking hooks at {result['configPath']}")
            for label in result["hooksInstalled"]:
                print(f"  + {label}")
        if cloak_agent in ("hermes", "all"):
            h_result = hermes_install(
                workspace=workspace,
                scope=args.scope,
            )
            from prismor.runtime.hooks import plugin_load_warning
            _why = plugin_load_warning("hermes", args.scope, workspace, plugin="prismor-cloak")
            if _why:
                print(f"Wrote the Hermes Agent cloaking plugin at {h_result['pluginDir']}, but it is NOT active: {_why}")
            else:
                print(f"Installed Hermes Agent cloaking plugin at {h_result['pluginDir']}")
            for label in h_result["hooksInstalled"]:
                print(f"  + {label}")
        if not shutil.which("jq"):
            _fix = ("winget install jqlang.jq   (or: scoop install jq)" if os.name == "nt"
                    else "brew install jq   (or: apt install jq)")
            sys.stderr.write("warning: jq is not on PATH. The cloaking hooks need it and will BLOCK every "
                             f"guarded tool call until it is installed: {_fix}\n")
        _sdir = (result if cloak_agent in ("claude", "all") else h_result).get("secretsDir", str(Path.home() / ".prismor" / "secrets"))
        print(f"Secrets directory: {_sdir}")
        print()
        _n = len(list_secrets())
        if _n:
            print(f"{_n} secret(s) already registered — see {_color('prismor cloak list', _CYAN)}")
        else:
            print("Next step: register your first secret with")
            print(f"  {_color('prismor cloak add <name>', _CYAN)}  (reads the value from stdin)")
        return

    if sub == "uninstall":
        cloak_agent = getattr(args, "agent", "claude")
        if cloak_agent in ("claude", "all"):
            result = cloak_uninstall(workspace=workspace, scope=args.scope)
            if result["removed"]:
                print(f"Removed Claude Code cloaking hooks from {result['configPath']}")
            else:
                print(f"No Claude Code cloaking hooks found at {result['configPath']}")
        if cloak_agent in ("hermes", "all"):
            h_result = hermes_uninstall(workspace=workspace, scope=args.scope)
            if h_result["removed"]:
                print(f"Removed Hermes Agent cloaking plugin from {h_result['pluginDir']}")
            else:
                print(f"No Hermes Agent cloaking plugin found at {h_result['pluginDir']}")
        return

    if sub == "status":
        print()
        print(f"  {_color('CLOAKING', _BOLD)}")
        print(f"  {_color('─' * 50, _DIM)}")
        # Claude Code cloaking status. With no explicit --scope, report the
        # scope the hooks actually live in: `prismor setup` with global scope
        # writes them to ~/.claude, and a project-only lookup called that
        # "not installed" while `prismor status` said the opposite.
        scopes = [args.scope] if args.scope else ["project", "user"]
        for _sc in scopes:
            result = cloak_status(workspace=workspace, scope=_sc)
            if result["installed"]:
                break
        else:  # nowhere installed: show the scope the user would install into
            result = cloak_status(workspace=workspace, scope=scopes[0])
            _sc = scopes[0]
        state = "installed" if result["installed"] else "not installed"
        if result["installed"] and not args.scope:
            state += " (project)" if _sc == "project" else " (global)"
        installed_color = _GREEN if result["installed"] else _YELLOW
        print(f"  {_color('Claude Code:', _GREEN)} {_color(state, installed_color)}")
        if result.get("configPath"):
            print(f"  {_color('Config:', _GREEN)}     {result['configPath']}")
        if result.get("events"):
            print(f"  {_color('Events:', _GREEN)}    {', '.join(result['events'])}")
        # Hermes Agent cloaking status
        h_result = hermes_status(workspace=workspace, scope=args.scope or "project")
        h_state = "installed" if h_result["installed"] else "not installed"
        h_color = _GREEN if h_result["installed"] else _YELLOW
        print(f"  {_color('Hermes Agent:', _GREEN)} {_color(h_state, h_color)}")
        if h_result.get("pluginDir"):
            print(f"  {_color('Plugin dir:', _GREEN)} {h_result['pluginDir']}")
        if h_result.get("hooks"):
            print(f"  {_color('Hooks:', _GREEN)}     {', '.join(h_result['hooks'])}")
        print(f"  {_color('Codex:', _GREEN)}       block-only; automatic decloak/output scrub unavailable")
        print(f"  {_color('Codex runner:', _GREEN)} prismor cloak run -- <command>")
        from prismor.runtime.hooks import opencode_cloak_state
        _oc = opencode_cloak_state(workspace)
        if _oc == "masks":
            print(f"  {_color('OpenCode:', _GREEN)}    masked by the Prismor plugin (output scrub; placeholders resolve in the child shell)")
        elif _oc == "old":
            print(f"  {_color('OpenCode:', _GREEN)}    {_color('plugin predates masking', _YELLOW)}; re-run `prismor install-hooks --agent opencode`")
        print(f"  {_color('Secrets dir:', _GREEN)} {result.get('secretsDir', h_result.get('secretsDir', str(Path.home() / '.prismor' / 'secrets')))}")
        secrets = list_secrets()
        if secrets:
            print(f"  {_color('Registered:', _GREEN)}  {len(secrets)} placeholder(s)")
        else:
            print(f"  {_color('Registered:', _GREEN)}  {_color('none', _DIM)}")
        print()
        return

    if sub == "run":
        from prismor.runtime.cloaking.runtime import run_decloaked_command
        try:
            code = run_decloaked_command(getattr(args, "cloak_run_command", []))
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            raise SystemExit(2)
        except OSError as exc:
            sys.stderr.write(f"error: cannot run command: {exc}\n")
            raise SystemExit(127)
        raise SystemExit(code)

    if sub == "add":
        if args.env_file:
            if args.name or args.value_file:
                sys.stderr.write("error: --env-file cannot be combined with a placeholder name or --from-file\n")
                raise SystemExit(1)
            skipped: list = []
            try:
                created = add_env_secrets(Path(args.env_file), skipped)
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"error: {exc}\n")
                raise SystemExit(1)
            print(f"Imported {len(created)} secret(s) from {args.env_file}:")
            print()
            from prismor.runtime.cloaking.runtime import is_scrubbable_secret
            config: list = []
            for entry in created:
                placeholder = f"@@SECRET:{entry['name']}@@"
                print(f"  {_color(placeholder, _CYAN)} ({entry['bytes']} bytes)")
                try:
                    if not is_scrubbable_secret(Path(entry["path"]).read_text(encoding="utf-8")):
                        config.append(entry["name"])
                except OSError:
                    pass
            print()
            if config:
                print(f"Not masked in output, they look like settings or are too short: {', '.join(config)}")
            if skipped:
                print(f"Skipped {len(skipped)} entry(ies) with an empty value: {', '.join(skipped)}")
            print("The model can now reference these values by placeholder name.")
            return

        if not args.name:
            sys.stderr.write("error: cloak add requires either NAME or --env-file\n")
            raise SystemExit(1)
        name = args.name
        if args.hosts:
            from prismor.runtime.cloaking import bindings
            try:
                hosts = [bindings.normalize_host(h) for h in args.hosts]
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
                raise SystemExit(1)
            _check_hosts_change(name, hosts)
        if args.ref:
            from prismor.runtime.cloaking.sources import SourceError, add_from_ref
            if args.value_file:
                sys.stderr.write("error: --from-ref cannot be combined with --from-file\n")
                raise SystemExit(1)
            from prismor.runtime.cloaking import mint
            if mint.is_mint_ref(args.ref):
                try:
                    names = mint.add(name, args.ref)
                except (SourceError, ValueError) as exc:
                    sys.stderr.write(f"error: {exc}\n")
                    raise SystemExit(1)
                print("Registered. Each command that names one of these gets its own short-lived credential:")
                for n in names:
                    print(f"  {_color(f'@@SECRET:{n}@@', _CYAN)}")
                    _save_hosts(n, args.hosts)
                return
            try:
                path = add_from_ref(name, args.ref)
            except (SourceError, ValueError) as exc:
                sys.stderr.write(f"error: {exc}\n")
                raise SystemExit(1)
            print(f"Registered @@SECRET:{name}@@ from {args.ref.split('://')[0]} at {path}")
            print(f"  `prismor cloak sync {name}` fetches it again after a rotation.")
            _save_hosts(name, args.hosts)
            return
        if args.value_file:
            try:
                from prismor.runtime.cloaking.secrets_store import strip_one_newline
                from prismor.runtime.winutil import decode_bytes
                value = strip_one_newline(decode_bytes(Path(args.value_file).read_bytes(), strict=True))
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"error: {exc}\n")
                raise SystemExit(1)
        else:
            # Read from stdin (so the value never appears in argv / history).
            from prismor.runtime.cloaking.secrets_store import is_console, strip_one_newline
            if is_console(sys.stdin):
                from getpass import getpass
                value = getpass(f"Enter value for @@SECRET:{name}@@ (input hidden): ")
            else:
                from prismor.runtime.winutil import read_stdin_text
                value = strip_one_newline(read_stdin_text())
                if "\ufffd" in value or re.search(r"\?{3,}", value):
                    sys.stderr.write("warning: the piped value has U+FFFD or a run of '?': the shell likely "
                                     "re-encoded non-ASCII text (PowerShell 5.1). Use --from-file instead.\n")
        try:
            path = add_secret(name, value)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"error: {exc}\n")
            raise SystemExit(1)
        print(f"Registered @@SECRET:{name}@@ ({len(value.encode('utf-8'))} bytes) at {path}")
        print("The model can now reference this secret in tool calls as:")
        print(f"  {_color(f'@@SECRET:{name}@@', _CYAN)}")
        _warn_unscrubbable(name, value)
        _save_hosts(name, args.hosts)
        return

    if sub == "hosts":
        from prismor.runtime.cloaking import bindings
        from prismor.runtime.cloaking.sources import load_sources
        name = args.name
        if not args.set_hosts and not args.any:
            hosts = bindings.load(secrets_dir()).get(name)
            print(f"@@SECRET:{name}@@ may be sent to: {', '.join(hosts)}" if hosts
                  else f"@@SECRET:{name}@@ is not bound: any command may use it")
            return
        from prismor.runtime.cloaking.secrets_store import is_registered
        if not is_registered(name):
            sys.stderr.write(f"error: no secret named {name!r}\n")
            raise SystemExit(1)
        if str(load_sources().get(name, {}).get("ref", "")).startswith("prismor://"):
            sys.stderr.write(f"error: @@SECRET:{name}@@ comes from your org vault; its hosts are set "
                             "in the org console\n")
            raise SystemExit(1)
        try:
            hosts = [] if args.any else [bindings.normalize_host(h) for h in args.set_hosts]
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            raise SystemExit(1)
        _check_hosts_change(name, hosts)
        bindings.save(secrets_dir(), name, hosts)
        print(f"@@SECRET:{name}@@ may be sent to: {', '.join(sorted(set(hosts)))}" if hosts
              else f"@@SECRET:{name}@@ is no longer bound: any command may use it")
        return

    if sub == "list":
        from prismor.runtime.cloaking import mint
        secrets, minted = list_secrets(), mint.recipes()
        if minted:
            print("Minted for each command that uses them (no value is stored):")
            print()
            for n, r in minted.items():
                print(f"  @@SECRET:{n}@@  (from {r['ref']})")
            print()
        if not secrets:
            if not minted:
                print(f"No secrets registered at {secrets_dir()}")
            return
        from prismor.runtime.cloaking.sources import load_sources
        sources = load_sources()
        from prismor.runtime.cloaking.runtime import is_scrubbable_secret
        from prismor.runtime.cloaking import bindings
        try:
            bound = bindings.load(secrets_dir())
        except (OSError, ValueError):
            bound = {}
        print(f"Registered secrets at {secrets_dir()}:")
        print()
        weak = 0
        for entry in secrets:
            ts = datetime.fromtimestamp(entry["modified"]).strftime("%Y-%m-%d %H:%M")
            tag = _color("[auto]", _DIM) + " " if entry["auto"] else ""
            src = sources.get(entry["name"], {}).get("ref")
            if src and src.startswith("prismor://"):
                src = f"org vault, v{sources[entry['name']].get('version', '?')}"
            try:  # the value is checked in-process, never printed
                raw = (secrets_dir() / entry["name"]).read_text(encoding="utf-8", errors="replace").rstrip("\n")
            except OSError:
                raw = None
            masked = raw is None or is_scrubbable_secret(raw)
            weak += not masked
            hosts = bound.get(entry["name"])
            print(f"  {tag}@@SECRET:{entry['name']}@@"
                  f"  ({entry['bytes']} bytes, updated {ts}{', from ' + src if src else ''}"
                  f"{', only to ' + ', '.join(hosts) if hosts else ''})"
                  + ("" if masked else "  " + _color("[not masked]", _YELLOW)))
        print()
        if weak:
            print(f"{weak} value(s) marked [not masked] look like config (too short, a common word, or a "
                  "bare URL), so Prismor never masks them in output or blocks reads of them. "
                  "Remove any that are not real secrets: prismor cloak remove <name>")
        return

    if sub == "sync":
        from prismor.runtime.cloaking.sources import sync as sync_sources
        from prismor.runtime.cloaking import managed
        from prismor.runtime.enterprise.identity import load_identity
        results = sync_sources(args.names or None)
        failed = any(r["status"] in ("error", "unknown") for r in results)
        vault: list = []
        if load_identity() and not args.names:
            try:
                vault = managed.sync()
            except managed.ManagedError as exc:
                print(f"  org vault: not synced: {exc}")
                failed = True
        if not results and not vault and not failed:
            print("No secrets were added with --from-ref or granted by your org console.")
            return
        for r in results:
            line = f"  @@SECRET:{r['name']}@@  {r['status']}"
            print(line + (f": {r['error']}" if r.get("error") else ""))
        for r in vault:
            note = {"conflict": ": this machine has its own secret with this name, kept it",
                    "removed": ": no longer granted by the org console, deleted"}.get(r["status"], "")
            ver = f" v{r['version']}" if r.get("version") else ""
            print(f"  @@SECRET:{r['name']}@@  {r['status']} (org vault{ver}){note}")
        if failed:
            raise SystemExit(1)
        return

    if sub == "remove":
        from prismor.runtime.cloaking.sources import forget, load_sources
        if str(load_sources().get(args.name, {}).get("ref", "")).startswith("prismor://"):
            print(f"@@SECRET:{args.name}@@ comes from your org vault. It comes back on the next sync "
                  "unless an admin removes your access in the console.")
        from prismor.runtime.cloaking import mint
        try:
            removed = remove_secret(args.name)
            minted = mint.remove(args.name)  # every field of a minted credential
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            raise SystemExit(1)
        forget(args.name)
        from prismor.runtime.cloaking import bindings
        gone = minted or [args.name]
        for n in gone:
            if n in bindings.load(secrets_dir()):
                bindings.save(secrets_dir(), n, None)
        if removed or minted:
            print("Removed " + ", ".join(f"@@SECRET:{n}@@" for n in gone))
        else:
            print(f"No secret named {args.name!r}")
        return

    if sub == "pattern":
        from prismor.runtime.cloaking import (
            add_pattern,
            builtin_patterns,
            custom_patterns_file,
            list_custom_patterns,
            list_org_patterns,
            org_patterns_file,
            remove_pattern,
        )

        psub = getattr(args, "pattern_command", None)

        if psub == "add":
            try:
                added = add_pattern(args.regex)
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
                raise SystemExit(1)
            if added:
                print(f"Added custom pattern: {args.regex}")
                print(f"  stored in {custom_patterns_file()}")
            else:
                print(f"Pattern already present (built-in or custom): {args.regex}")
            return

        if psub == "remove":
            try:
                removed = remove_pattern(args.regex)
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
                raise SystemExit(1)
            print(
                f"Removed custom pattern: {args.regex}" if removed
                else f"No custom pattern matching: {args.regex}"
            )
            return

        # Default / "list": show built-ins and custom patterns.
        builtins = builtin_patterns()
        custom = list_custom_patterns()
        print(f"  {_color('BUILT-IN PATTERNS', _BOLD)} ({len(builtins)})")
        print(f"  {_color('─' * 50, _DIM)}")
        for p in builtins:
            print(f"  {_color('•', _DIM)} {p}")
        print()
        label = _color("CUSTOM PATTERNS", _BOLD)
        print(f"  {label} ({len(custom)})  {_color(str(custom_patterns_file()), _DIM)}")
        print(f"  {_color('─' * 50, _DIM)}")
        if custom:
            for p in custom:
                print(f"  {_color('•', _CYAN)} {p}")
        else:
            print(f"  {_color('none — add with: prismor cloak pattern add <regex>', _DIM)}")
        print()
        org = list_org_patterns()
        if org:
            label = _color("ORG PATTERNS", _BOLD)
            print(f"  {label} ({len(org)})  {_color(str(org_patterns_file()), _DIM)}")
            print(f"  {_color('─' * 50, _DIM)}")
            for p in org:
                print(f"  {_color('•', _CYAN)} {p}")
            print(f"  {_color('pushed by your org policy; managed in the Prismor console', _DIM)}")
            print()
        return

    raise SystemExit("Usage: prismor cloak {install|uninstall|add|list|remove|status|run|pattern}")


# ── canary subcommands ─────────────────────────────────────────────
def _cmd_canary(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import canary as canary_mod
    sub = getattr(args, "canary_command", None)
    if sub == "plant":
        try:
            entry = canary_mod.plant(
                Path(args.path),
                template=args.type,
                webhook=args.webhook,
                force=args.force,
            )
        except FileExistsError as exc:
            sys.stderr.write(f"error: {exc}\n")
            raise SystemExit(1)
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            raise SystemExit(1)
        print(_color(f"Planted {args.type} canary", _GREEN) + f" at {entry['path']}")
        print(f"  id:     {entry['id']}")
        print(f"  type:   {entry['type']}")
        if entry.get("webhook"):
            print(f"  beacon: {entry['webhook']}")
        print(f"  marker: {entry['marker']}  " + _color("(keep private)", _DIM))
        print()
        print(_color("Any read of this file by any agent will raise a CRITICAL finding.", _YELLOW))
        return
    if sub == "list" or sub is None:
        entries = canary_mod.list_canaries()
        if not entries:
            print("No canaries planted. Try:  prismor canary plant ~/.aws/credentials.canary --type aws")
            return
        print(f"  {_color('PRISMOR', _BOLD)}  canaries")
        print(f"  {_color('─' * 50, _DIM)}")
        for e in entries:
            print(f"  {e['id']}  {e['type']:7s}  {e['path']}")
            if e.get("webhook"):
                print(f"     beacon: {e['webhook']}")
        return
    if sub == "remove":
        removed = canary_mod.unplant(args.identifier)
        if removed is None:
            sys.stderr.write(f"No canary matching '{args.identifier}'\n")
            raise SystemExit(1)
        print(_color("Removed canary", _GREEN) + f" {removed['id']} at {removed['path']}")
        return
    if sub == "status":
        entries = canary_mod.list_canaries()
        markers = len(canary_mod.get_markers())
        print(f"  Canaries planted: {len(entries)}")
        print(f"  Active markers:   {markers}")
        if entries:
            by_type: Dict[str, int] = {}
            for e in entries:
                by_type[e["type"]] = by_type.get(e["type"], 0) + 1
            for t, n in sorted(by_type.items()):
                print(f"    {t:8s}  {n}")
        from prismor.runtime.store import prismor_home
        try:
            hits = canary_mod.recent_hits(prismor_home() / "prismor.db")
        except Exception as exc:
            print(f"  Recent hits:      unavailable ({exc})")
            return
        print(f"  Recent hits:      {'' if hits else 'none recorded'}".rstrip())
        for h in hits:
            what = " ".join(str(h["evidence"] or "").split())[:100]
            print(safe_text(f"    {h['ts'] or '-'}  {h['agent'] or '-'}  {what}"))
        return
    raise SystemExit(f"Unsupported command: {args.command}")


# ── egress subcommands ─────────────────────────────────────────────
def _cmd_mirror(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import mirror_cli
    sys.exit(mirror_cli.run(args, workspace))


def _cmd_elevenlabs(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import elevenlabs_cli
    sys.exit(elevenlabs_cli.run(args))


def _cmd_egress(args: argparse.Namespace, parser: argparse.ArgumentParser, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import egress_cli

    ec = getattr(args, "egress_command", None)
    if ec == "show":
        egress_cli.egress_show(workspace)
        return
    if ec == "report":
        egress_cli.egress_report(workspace, last=args.last,
                                 fail_on_block=args.fail_on_block)
        return
    if ec == "test":
        egress_cli.egress_test(workspace, args.target, agent=args.agent)
        return
    if ec == "allow":
        egress_cli.egress_allow(workspace, args.host, reason=args.reason)
        return
    if ec == "deny":
        egress_cli.egress_deny(workspace, args.host, reason=args.reason)
        return
    if ec == "rm":
        egress_cli.egress_rm(workspace, args.host)
        return
    if ec in ("enable", "disable"):
        egress_cli.egress_set(workspace, "enabled", ec == "enable")
        return
    if ec in ("mode", "default"):
        egress_cli.egress_set(workspace, ec, args.value)
        return
    if ec == "migrate":
        egress_cli.egress_migrate(workspace)
        return
    if ec == "request":
        egress_cli.egress_request(workspace, args.host, reason=args.reason)
        return
    parser.parse_args(["egress", "--help"])
    return


# ── tags subcommands ───────────────────────────────────────────────
def _cmd_tags(args: argparse.Namespace, parser: argparse.ArgumentParser, workspace: Path, **_: Any) -> Any:
    from prismor.runtime import tags_cli

    tc = getattr(args, "tags_command", None)
    if tc == "list":
        tags_cli.tags_list(workspace, last=args.last)
        return
    if tc == "set":
        tags_cli.tags_set(workspace, args.tool, args.tag)
        return
    if tc == "rm":
        tags_cli.tags_rm(workspace, args.tool, args.tag)
        return
    if tc == "rules":
        if args.rules_action == "add":
            if not args.expr:
                print("usage: prismor tags rules add \"<expr>\"")
                sys.exit(2)
            tags_cli.rules_add(workspace, args.expr)
        elif args.rules_action == "rm":
            if not args.expr:
                print("usage: prismor tags rules rm <index|expr>")
                sys.exit(2)
            tags_cli.rules_rm(workspace, args.expr)
        else:
            tags_cli.rules_list(workspace)
        return
    if tc == "provenance":
        tags_cli.tags_provenance(workspace, getattr(args, "path", None))
        return
    if tc == "edit":
        tags_cli.tags_edit(workspace)
        return
    if tc == "lint":
        tags_cli.tags_lint(workspace, getattr(args, "file", None))
        return
    if tc == "contracts":
        tags_cli.tags_contracts(workspace)
        return
    if tc == "label":
        tags_cli.tags_label(workspace, getattr(args, "session", None))
        return
    if tc == "coverage":
        tags_cli.tags_coverage(workspace, last=args.last, as_json=args.json)
        return
    if tc == "test":
        tags_cli.tags_test(workspace, session=args.session, last=args.last,
                           extra_rules=args.rule,
                           fail_on_hit=args.fail_on_hit)
        return
    parser.parse_args(["tags", "--help"])
    return


# ── allow ──────────────────────────────────────────────────────────
def _cmd_allow(args: argparse.Namespace, workspace: Path, ws_value: Optional[str] = None, **_: Any) -> Any:
    if getattr(args, "call", None) and not ws_value:
        # The exception belongs where the call was blocked, not where the
        # person happens to paste this.
        from prismor.runtime.approvals_local import saved_command
        ws_value = (saved_command(args.call) or {}).get("workspace")
        workspace = Path(ws_value) if ws_value else workspace
    rc = _allow_cmd(args, workspace)
    if rc == 0 and not ws_value and not args.list_allows and not args.undo:
        _warn_global_hook_reads_elsewhere(workspace)
    raise SystemExit(rc)


def _warn_global_hook_reads_elsewhere(workspace: Path) -> None:
    """Say so when a global hook will not see the exception just saved.

    ``allow`` saves to the nearest folder with a policy or .git; a global hook
    reads the git root, or the current folder outside git. The hook does not
    use this lookup because a policy file planted in a shared parent folder, or
    nested in a repo, could then relax rules it cannot reach today."""
    try:
        import shlex
        from prismor.runtime.hooks import hook_installed
        cwd = Path.cwd().resolve()
        hook_root = _git_root_or_self(cwd)
        if hook_root == workspace.resolve():
            return
        # A project hook installed in this folder replaces the global one here,
        # and it reads this folder's policy.
        if not any(hook_installed(a, "global", workspace) and not (
                       cwd == workspace.resolve() and hook_installed(a, "project", cwd)
                       and _global_hook_yields(a, {"cwd": str(cwd)}, None))
                   for a in _SUPPORTED_AGENTS):
            return
    except Exception:  # the exception is already saved; a notice must not fail it
        return
    again = f"run the same command again with: --workspace {shlex.quote(str(hook_root))}"
    print(f"\nNote: this was saved in {workspace / '.prismor' / 'policy.yaml'}.")
    if (hook_root / ".git").exists():
        print(f"For an agent working in {cwd}, your global hook reads the policy in {hook_root}, "
              "so it will not see this change.")
        print(f"To cover {hook_root} (the whole repo), {again}")
        return
    # Outside git: see PolicyEngine._parent_rules.
    print(f"For an agent working in {cwd}, your global hook takes only blocking rules from that "
          "policy, so this change lifts only the blocks that come from it.")
    print(f"To lift any other block there, {again}")
    print(f"{hook_root} then has its own policy, and the blocking rules in {workspace} "
          "no longer apply to it.")


# ── policy subcommands ─────────────────────────────────────────────
def _cmd_policy(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    if args.policy_command == "init":
        _policy_init(workspace)
        return
    if args.policy_command == "validate":
        _policy_validate(Path(args.file) if args.file else workspace / ".prismor" / "policy.yaml")
        return
    if args.policy_command == "show":
        _policy_show(workspace)
        return
    if args.policy_command == "export":
        _policy_export(workspace, output=getattr(args, "output", None))
        return
    if args.policy_command == "edit":
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            sys.stderr.write("prismor policy edit needs a terminal. In scripts, use "
                             "`prismor allow <rule> --off` or edit .prismor/policy.yaml.\n")
            raise SystemExit(2)
        _policy_edit(workspace)
        return
    if args.policy_command == "pack":
        raise SystemExit(_policy_pack(args))
    if args.policy_command == "test":
        _policy_test(workspace, test_file=getattr(args, "file", None),
                     policy_file=getattr(args, "policy", None),
                     name_filter=getattr(args, "filter", None),
                     as_json=getattr(args, "json", False))
        return
    # No action given → print usage instead of the cryptic
    # "Unsupported command: policy" (the command IS supported; it needs an action).
    sys.stderr.write(
        "Usage: prismor policy {init|validate|show|export|edit|test|pack}\n"
        "  init      Write a starter .prismor/policy.yaml\n"
        "  validate  Check a policy file against the schema + floor\n"
        "  show      Print the effective policy for this workspace\n"
        "  export    Print the effective policy as JSON (for non-Python consumers)\n"
        "  edit      Open the policy in $EDITOR\n"
        "  test      Run policy-tests.yaml against the engine\n"
        "  pack      Add, update or remove shared policy packs from GitHub\n"
    )
    raise SystemExit(2)


# ── mode subcommands (governance mode templates) ────────────────────
def _cmd_mode(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.modes import (
        ModeError, apply_mode, active_mode, has_drifted, is_observe_build,
        compile_mode, get_mode, format_list, format_explain, coverage,
        sandbox_preflight,
    )
    sub = getattr(args, "mode_command", None)
    try:
        if sub == "list":
            print(format_list(workspace))
            return
        if sub == "explain":
            print(format_explain(get_mode(args.mode_id)))
            return
        if sub == "show":
            mode_id = active_mode(workspace)
            if mode_id is None:
                print("No governance mode applied to this workspace.")
                print("  prismor mode list   see the modes and what each costs")
                return
            mode = get_mode(mode_id)
            blocking, total = coverage(mode)
            print(f"  {_color('Mode', _BOLD)}      {mode_id}  ({mode.get('name', '')})")
            previewing = is_observe_build(workspace)
            if previewing:
                print(_color("  Preview", _YELLOW) +
                      f"   --observe build: nothing blocks. {blocking} of "
                      f"{total} rules would block without it.")
            else:
                print(f"  Rules     {blocking} of {total} block")
            # Apply-time degradation cannot see an engine that went away
            # afterwards, so check the live host too. Commands still run and
            # are still screened — what is missing is OS containment, and
            # that is what this line has to say, precisely.
            if not previewing:
                problem = sandbox_preflight(mode)
                if problem is not None:
                    print(_color("  Sandbox", _YELLOW) +
                          f"   skipped — no native sandbox here ({problem})")
                    print("            commands run unsandboxed; rules, egress "
                          "and tag rules still apply")
            print(f"  Policy    {workspace / '.prismor' / 'policy.yaml'}")
            if has_drifted(workspace):
                print(_color("  Drift", _YELLOW) +
                      "     the policy has been hand-edited since this mode was applied")
                print(f"            re-apply with `prismor mode apply {mode_id} --force` to reset")
            return
        if sub == "apply":
            mode = get_mode(args.mode_id)
            observe = getattr(args, "observe", False)
            if observe and not sys.stdin.isatty():
                sys.stderr.write(
                    "prismor mode apply --observe needs a terminal. "
                    "Run it yourself, not through an agent.\n"
                )
                raise SystemExit(2)
            if getattr(args, "dry_run", False):
                sys.stdout.write(compile_mode(mode, observe=observe))
                return
            path, notes = apply_mode(
                workspace, args.mode_id, force=args.force, observe=observe
            )
            label = "Applied (preview)" if observe else "Applied"
            print(_color(label, _GREEN) + f" mode '{args.mode_id}' → {path}")
            for note in notes:
                print(f"  {_color('·', _DIM)} {note}")
            print(f"\n  What it does not stop:  prismor mode explain {args.mode_id}")
            return
    except ModeError as exc:
        sys.stderr.write(f"prismor mode: {exc}\n")
        raise SystemExit(1)
    sys.stderr.write(
        "Usage: prismor mode {list|explain|apply|show}\n"
        "  list             The governance modes, with coverage and friction\n"
        "  explain <id>     Risk/reward preview — including what the mode does NOT stop\n"
        "  apply <id>       Compile the mode into .prismor/policy.yaml (--dry-run to preview)\n"
        "                   --observe compiles the same posture with nothing blocking\n"
        "  show             Which mode this workspace runs, and whether it has drifted\n"
    )
    raise SystemExit(2)


# ── scope subcommands ───────────────────────────────────────────────
def _cmd_scope(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    from prismor.runtime.scoped_agent import (
        load_scoped_rules, clear_scoped_rules,
        list_scoped_sessions, format_scoped_rules_box, resolve_session_ref,
    )
    from datetime import datetime as _dt

    def _print_scoped_list(sessions):
        for s in sessions:
            tools = ", ".join(s["rules"].get("allowed_tools", []))
            when = _dt.fromtimestamp(s["updated"]).strftime("%b %d %H:%M")
            flags = []
            if s["rules"].get("cleared"):
                flags.append("cleared")
            if s["rules"].get("paused"):
                flags.append("paused")
            if s["rules"].get("operator_edited") and not s["rules"].get("cleared"):
                flags.append("hand-edited")
            if s["rules"].get("prompts_seen"):
                flags.append(f"{s['rules']['prompts_seen']} prompts")
            extra = f"  ({'; '.join(flags)})" if flags else ""
            print(f"  {when}  {s['session_id']}  tools: [{tools}]{extra}")

    sub = getattr(args, "scope_command", None)
    if getattr(args, "session_id", None):
        args.session_id = resolve_session_ref(workspace, args.session_id)
    if getattr(args, "session_id_pos", None):
        args.session_id_pos = resolve_session_ref(workspace, args.session_id_pos)
    if sub == "show":
        sid = getattr(args, "session_id", None) or getattr(args, "session_id_pos", None)
        if sid:
            rules = load_scoped_rules(workspace, sid)
            if rules is None:
                print(f"No scoped rules for session '{sid}'")
                return
            print(format_scoped_rules_box(rules))
        else:
            # No session id → a compact list (not a wall of full boxes for
            # every session). Pass an id to see one session's rules in full.
            sessions = list_scoped_sessions(workspace)
            if not sessions:
                print("No active scoped sessions.")
                return
            print("Showing all scoped sessions (newest first) — full rules: prismor scope show <session-id|latest>")
            _print_scoped_list(sessions)
        return
    if sub == "list":
        sessions = list_scoped_sessions(workspace)
        if not sessions:
            print("No active scoped sessions.")
            return
        print(f"  {_color('PRISMOR', _BOLD)}  scoped sessions  (newest first; `latest` or a unique id prefix works everywhere)")
        print(f"  {_color('─' * 50, _DIM)}")
        _print_scoped_list(sessions)
        return
    if sub == "edit":
        sid = args.session_id
        from prismor.runtime.scoped_agent import _scoped_path
        path = _scoped_path(workspace, sid)
        if not path.exists():
            sys.stderr.write(f"No scoped rules for session '{sid}'\n")
            raise SystemExit(1)
        editor = os.environ.get("EDITOR", "vi")
        _before = path.read_text(encoding="utf-8")
        subprocess.run([editor, str(path)])
        try:
            _after = path.read_text(encoding="utf-8")
            _rules = json.loads(_after)
        except (OSError, json.JSONDecodeError) as _exc:
            sys.stderr.write(f"prismor scope edit: {path} is not valid JSON after editing ({_exc}). "
                             f"Restoring the previous rules.\n")
            path.write_text(_before, encoding="utf-8")
            raise SystemExit(1)
        if _after != _before:
            # A hand-edited scope is authoritative: stop auto-widening it.
            _rules["operator_edited"] = True
            path.write_text(json.dumps(_rules, indent=2) + "\n", encoding="utf-8")
            print(_color("Saved", _GREEN) + f" scoped rules for session '{sid}' (auto-widening off for this session)")
        return
    if sub == "clear":
        sid = args.session_id
        if clear_scoped_rules(workspace, sid):
            print(_color("Cleared", _GREEN) + f" scoped rules for session '{sid}' "
                  "— every tool is allowed and auto-scoping is off for the rest of this session.")
        else:
            print(f"Session '{sid}' had no active scope; recorded it as cleared so none is synthesized later.")
        return
    # No action → print usage instead of dumping every session's full box.
    sys.stderr.write(
        "Usage: prismor scope {list|show|edit|clear} [session-id|latest]\n"
        "  list             List active scoped sessions (newest first)\n"
        "  show [session]   Show rules — compact for all, full for one session\n"
        "  edit <session>   Edit a session's scoped rules in $EDITOR (turns off auto-widening)\n"
        "  clear <session>  Stop scoping a session (all tools allowed; auto-scoping off)\n"
        "  A session may be given as `latest` or any unique prefix of its id.\n"
    )
    raise SystemExit(2)


# ── learn subcommand ──────────────────────────────────────────────
def _apply_exception(candidate_id: int, workspace: Path) -> None:
    """`learn --apply` on a drafted exception. It loosens policy, so a person
    must confirm it, and everything is checked again on the current label."""
    from prismor.runtime import fp_exceptions as _fpx
    from prismor.runtime.enterprise import fp_report as _fp

    # The reviewer may have changed the label since the draft was made.
    pulled = _fp.pull_labels(workspace)
    if not pulled.get("ok"):
        sys.stderr.write(f"[prismor] could not check the console for a newer label: {pulled.get('error')}\n")
    saved = _fpx.get(workspace, candidate_id) or {}
    try:
        draft = _fpx.draft_for(workspace, saved["event_id"])
    except _fpx.NoDraft as exc:
        sys.stderr.write(f"Not applied: {exc}\n")
        raise SystemExit(1)
    if not draft["editable"]:
        sys.stderr.write("Not applied: your organization enforces this rule. An admin can allow this exact "
                         f"call on the console:\n  {draft.get('url') or 'open the event under Sessions'}\n")
        raise SystemExit(1)

    def _shown() -> _Shown:
        from prismor.runtime.allow import policy_path
        lines = [f"  Rule:    {draft['rule_id']}", f"  File:    {policy_path(workspace)}",
                 "  Allows:  this exact command, every time, until you remove it", "  Command:"]
        return lines + _quoted(draft["command"]), draft["pattern"]

    _confirm_person(f"prismor learn --apply {candidate_id}", "stop a rule blocking one command", show=_shown)
    entry = _fpx.apply(workspace, candidate_id, draft)
    print(_color("Added", _GREEN) + f" {entry['id']}: {draft['rule_id']} will not stop that exact command.")
    if draft["other_rules"]:
        print(f"Other rules still stop it: {', '.join(draft['other_rules'])}")
    print(f"Undo: prismor allow --undo {entry['id']}")


def _cmd_learn(args: argparse.Namespace, workspace: Path, **_: Any) -> Any:
    import sqlite3
    from prismor.runtime.learning import (
        mine_patterns, track_false_positives, propose_rule_refinements,
        save_candidate_rules, list_candidate_rules,
        accept_candidate_rule, reject_candidate_rule,
        format_learning_report, format_exception,
    )
    from prismor.runtime import fp_exceptions as _fpx

    # Accept a candidate
    if getattr(args, "apply", None) is not None:
        if _fpx.get(workspace, args.apply):
            _apply_exception(args.apply, workspace)
            return
        rule = accept_candidate_rule(workspace, args.apply)
        if rule is None:
            sys.stderr.write(f"No pending candidate with id {args.apply}\n")
            raise SystemExit(1)
        # Append to project policy
        import yaml
        policy_path = workspace / ".prismor" / "policy.yaml"
        policy: Dict[str, Any] = {}
        if policy_path.exists():
            policy = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
        # A freshly-created file needs the same required `version` field
        # `prismor policy init` stamps — otherwise the very next step the
        # docs recommend (`prismor policy validate`) fails immediately.
        # See PrismorSec/prismor#147.
        policy.setdefault("version", "1.0")
        rules_list = policy.setdefault("rules", [])
        rules_list.append(rule)
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text(yaml.dump(policy, default_flow_style=False, sort_keys=False), encoding="utf-8")
        print(_color("Accepted", _GREEN) + f" candidate rule '{rule['id']}' → .prismor/policy.yaml")
        return

    # Reject a candidate
    if getattr(args, "reject", None) is not None:
        if _fpx.close(workspace, args.reject, "rejected") or reject_candidate_rule(workspace, args.reject):
            print(_color("Rejected", _YELLOW) + f" candidate #{args.reject}")
        else:
            sys.stderr.write(f"No pending candidate with id {args.reject}\n")
            raise SystemExit(1)
        return

    # List candidates
    if getattr(args, "candidates", False):
        pending = list_candidate_rules(workspace, status="pending")
        drafts = _fpx.pending(workspace)
        if drafts:
            print(f"  {_color('PRISMOR', _BOLD)}  exceptions drafted from reviewer labels")
            for d in drafts:
                print("\n".join(format_exception(d)) + "\n")
        if drafts and not pending:
            return
        if not pending:
            print("No pending candidate rules.")
            return
        print(f"  {_color('PRISMOR', _BOLD)}  candidate rules")
        print(f"  {_color('─' * 50, _DIM)}")
        for c in pending:
            rule = c["rule"]
            print(f"  [{c['id']}] {rule.get('title', rule.get('id', '?'))}")
            print(f"       Confidence: {c['confidence']:.0%}  |  Support: {c['support_count']}  |  Source: {c['source']}")
            if c.get("sample_evidence"):
                print(f"       Sample: {safe_text(c['sample_evidence'][:100])}")
            print()
        print(f"Use {_color('prismor learn --apply ID', _BOLD)} to accept a rule.")
        return

    # Human verdicts from the console first: they outrank local dismissals.
    if getattr(args, "console", False):
        from prismor.runtime.enterprise import fp_report as _fp
        pulled = _fp.pull_labels(workspace)
        if pulled.get("ok"):
            sys.stderr.write(f"[prismor] pulled {pulled['saved']} label(s) from the console\n")
        else:
            sys.stderr.write(f"[prismor] could not pull console labels: {pulled.get('error')}\n")

    # Run full learning analysis
    candidates = mine_patterns(workspace, min_support=args.min_support)
    false_pos = track_false_positives(workspace, threshold=args.fp_threshold)
    refinements = propose_rule_refinements(workspace)
    try:
        exceptions = _fpx.propose(workspace)
    except (_fpx.NoDraft, sqlite3.Error, ValueError) as exc:  # one bad row must not cost the whole report
        sys.stderr.write(f"[prismor] no exceptions drafted: {exc}\n")
        exceptions = {"drafts": [], "skipped": []}

    # Save mined candidates
    if candidates:
        saved = save_candidate_rules(workspace, candidates)
        if saved:
            sys.stderr.write(f"[prismor] saved {saved} candidate rule(s) to database\n")

    if getattr(args, "json_output", False):
        print(json.dumps({
            "candidates": [{"id": c.get("id"), "rule": c["rule"], "confidence": c["confidence"],
                            "support_count": c["support_count"], "source": c["source"]}
                           for c in candidates],
            "false_positives": false_pos,
            "exceptions": exceptions,
            "refinements": refinements,
        }, indent=2))
    else:
        print(format_learning_report(candidates, false_pos, refinements, exceptions))
    return


def _cmd_update(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime import __version__ as _current
    from prismor.runtime.version_check import fetch_latest, record_latest
    check_only = getattr(args, "check_only", False)
    latest = fetch_latest(timeout=10)
    if latest is None:
        sys.stderr.write("prismor update: could not reach PyPI\n")
        raise SystemExit(1)
    record_latest(latest)

    if latest == _current:
        print(f"prismor {_current} is already the latest version.")
        return

    print(f"Update available: {_current} → {latest}")
    if check_only:
        print("Run 'prismor update' (without --check) to install.")
        return

    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--upgrade", "prismor"],
        check=False,
    )
    if result.returncode == 0:
        print(f"Updated to prismor {latest}. Restart your shell or agent to use the new version.")
        # The new code is on disk now; a fresh interpreter runs it, so the
        # agent guidance setup wrote follows the upgrade.
        subprocess.run(
            [sys.executable, "-c",
             "from prismor.runtime.setup_wizard import refresh_guidance as r\n"
             "for line in r(): print('Refreshed agent guidance in ' + line)"],
            check=False,
        )
    else:
        sys.stderr.write("pip upgrade failed — check the output above.\n")
        raise SystemExit(result.returncode)
    return


def _cmd_memory(args: argparse.Namespace, **_: Any) -> Any:
    _run_memory(args)
    return


def _cmd_skills(args: argparse.Namespace, **_: Any) -> Any:
    _run_skills(args)
    return


def _cmd_extensions(args: argparse.Namespace, **_: Any) -> Any:
    _run_extensions(args)
    return


def _cmd_exec_hook(args: argparse.Namespace, **_: Any) -> Any:
    from prismor.runtime.extensions import run_wrapped_hook
    _hc = args.hook_command[1:] if args.hook_command[:1] == ["--"] else args.hook_command
    raise SystemExit(run_wrapped_hook(args.id, " ".join(_hc)))


# Command name -> handler. main() resolves the workspace, then calls one of these.
_COMMANDS: Dict[str, Any] = {
    "eval-server": _cmd_eval_server,
    "copilot-studio": _cmd_copilot_studio,
    "chatgpt-logs": _cmd_chatgpt_logs,
    "proxy": _cmd_proxy,
    "inference-hook": _cmd_inference_hook,
    "inference-hook-server": _cmd_inference_hook,
    "dashboard": _cmd_dashboard,
    "serve": _cmd_dashboard,
    "info": _cmd_info,
    "login": _cmd_login,
    "enroll": _cmd_enroll,
    "system-sync": _cmd_system_sync,
    "wsl-sync": _cmd_wsl_sync,
    "enroll-status": _cmd_enroll_status,
    "doctor": _cmd_doctor,
    "trail": _cmd_trail,
    "query": _cmd_query,
    "storage": _cmd_storage,
    "docs": _cmd_docs,
    "attest": _cmd_attest,
    "discover": _cmd_discover,
    "aibom": _cmd_aibom,
    "logout": _cmd_logout,
    "unlock": _cmd_unlock,
    "lock": _cmd_unlock,
    "approvals": _cmd_approvals,
    "pause": _cmd_pause,
    "pause-hard": _cmd_pause,
    "resume": _cmd_resume,
    "workspace": _cmd_workspace,
    "hosted-proxy": _cmd_hosted_proxy,
    "report-fp": _cmd_report_fp,
    "exempt": _cmd_exempt,
    "check": _cmd_check,
    "semantic-check": _cmd_semantic_check,
    "scan": _cmd_scan,
    "deps": _cmd_deps,
    "feed": _cmd_feed,
    "audit": _cmd_audit,
    "surfaces": _cmd_surfaces,
    "spend": _cmd_spend,
    "rate": _cmd_rate,
    "status": _cmd_status,
    "analyze": _cmd_analyze,
    "analyze-history": _cmd_analyze_history,
    "sessions": _cmd_sessions,
    "session": _cmd_session,
    "explain": _cmd_explain,
    "traces": _cmd_traces,
    "rca": _cmd_rca,
    "blame": _cmd_rca,
    "friction": _cmd_rca,
    "tokens": _cmd_tokens,
    "install-hooks": _cmd_install_hooks,
    "uninstall-hooks": _cmd_uninstall_hooks,
    "mcp-gateway": _cmd_mcp_gateway,
    "acp": _cmd_acp,
    "hook-dispatch": _cmd_hook_dispatch,
    "sandbox": _cmd_sandbox,
    "setup": _cmd_setup,
    "iam": _cmd_iam,
    "agents": _cmd_agents,
    "sweep": _cmd_sweep,
    "cloak": _cmd_cloak,
    "canary": _cmd_canary,
    "mirror": _cmd_mirror,
    "elevenlabs": _cmd_elevenlabs,
    "egress": _cmd_egress,
    "tags": _cmd_tags,
    "allow": _cmd_allow,
    "policy": _cmd_policy,
    "mode": _cmd_mode,
    "scope": _cmd_scope,
    "learn": _cmd_learn,
    "update": _cmd_update,
    "memory": _cmd_memory,
    "skills": _cmd_skills,
    "extensions": _cmd_extensions,
    "exec-hook": _cmd_exec_hook,
}


def _add_hook_dispatch_parser(subparsers: Any) -> None:
    hook_dispatch = subparsers.add_parser("hook-dispatch", help="(internal) Called by IDE hooks")
    hook_dispatch.add_argument("--workspace", help="Workspace path")
    # Every agent install-hooks writes a command for; a hand-kept list here once
    # left gemini and opencode out, so their hooks died in argparse with exit 2.
    hook_dispatch.add_argument("--agent", choices=_SUPPORTED_AGENTS, required=True)
    hook_dispatch.add_argument("--mode", choices=["observe", "enforce"], default="observe")
    # For hooks whose payload may not name its event (Antigravity).
    hook_dispatch.add_argument("--event", help="Hook event this command is registered under")


def _hook_dispatch_parser() -> argparse.ArgumentParser:
    """build_parser() cut down to hook-dispatch. The full CLI is ~340
    subparsers, and building it is a fixed cost on every tool call."""
    parser = argparse.ArgumentParser(prog="prismor")
    parser.add_argument("--workspace", help="Workspace path (applies to all commands)")
    _add_hook_dispatch_parser(parser.add_subparsers(dest="command"))
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        # `prismor` is the canonical entrypoint that forwards here, so anchor
        # usage/error strings to it instead of leaking the module filename
        # (argparse otherwise shows "immunity_cli.py" in subcommand usage/errors).
        prog="prismor",
        description="Prismor — runtime security for AI coding agents.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--workspace", help="Workspace path (applies to all commands)")
    parser.add_argument("--version", action="version", version=f"prismor {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    # ── info (deprecated alias of status) ───────────────────────────────
    subparsers.add_parser("info", help="(deprecated) alias of `status`")

    # ── dashboard / serve: local web dashboard ──────────────────────────
    # `dashboard` opens the browser-based web dashboard. `serve` is a
    # deprecated alias that stays headless (no browser).
    for _name, _help in (
        ("dashboard", "Open the Prismor web dashboard (starts a local server + browser)"),
        ("serve", "(deprecated) alias of `dashboard --no-open` — headless server only"),
    ):
        _dp = subparsers.add_parser(_name, help=_help)
        _dp.add_argument(
            "--port", type=int, default=7070,
            help="Port to listen on (default: 7070)",
        )
        _dp.add_argument(
            "--host", default="127.0.0.1",
            help="Host to bind to (default: 127.0.0.1)",
        )
        _dp.add_argument(
            "--no-open", action="store_true",
            help="Don't open a browser tab (headless server only)",
        )
        # main() already resolves --workspace for every command by scanning
        # argv, and run_server is handed the result — but argparse rejected the
        # flag here, so `prismor dashboard --workspace X` died with
        # "unrecognized arguments" while every sibling command accepted it.
        _dp.add_argument(
            "--workspace",
            help="Workspace whose policy, agents and MCP servers to show "
                 "(default: $PRISMOR_WORKSPACE, then cwd)",
        )

    # ── eval-server: HTTP evaluation endpoint ───────────────────────────
    _ep = subparsers.add_parser(
        "eval-server",
        help="Start an HTTP evaluation server for non-Python adapters (Vercel AI SDK, etc.)",
    )
    _ep.add_argument("--port", type=int, default=7071, help="Port to listen on (default: 7071)")
    _ep.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    _ep.add_argument("--workspace", default=None, help="Workspace path for policy/IAM (default: cwd)")
    _ep.add_argument("--api-key", default=None, help="Require Authorization: Bearer <key> on /v1/evaluate (default: $PRISMOR_EVAL_KEY); needed when exposing beyond localhost")
    # Verified end-user identity for hosts without a signed org policy (the
    # org's settings.identity wins when present). docs/identity-verification.md
    from prismor.runtime.identity_token import add_cli_args as _add_identity_args
    _add_identity_args(_ep)

    # ── proxy: the LLM lane (governs agents that cannot be hooked) ───────
    _pp = subparsers.add_parser(
        "proxy",
        help="Run the Prismor LLM/A2A proxy — screen model traffic and agent-to-agent messages, plus every tool call the model proposes",
        description="Sits in front of Anthropic, OpenAI-compatible and Google Gen AI endpoints so "
        "an agent Prismor cannot hook is still governed: point it at the proxy with "
        "ANTHROPIC_BASE_URL, OPENAI_BASE_URL, or the Gen AI SDK's HttpOptions(base_url=...). "
        "The outbound prompt is screened and cloak-masked; every proposed tool call in the "
        "response is reshaped into the same event a Bash hook produces and run through the same "
        "policy, so a rule that stops a command at the hook layer also stops the model from "
        "proposing it. Streaming tool calls are held until they can be judged. Virtual keys in "
        "the config swap a Prismor key for the real provider credential, so agents never hold one. "
        "It also governs A2A (Agent-to-Agent) JSON-RPC traffic on the same endpoint: point an A2A "
        "client base URL at the proxy and the message an agent sends to another agent is screened "
        "and cloak-masked through the same policy. Managed endpoints work too: an upstream "
        "can set auth=aws-sigv4 (Bedrock) or auth=gcp-oauth (Vertex) so the proxy signs or "
        "mints the credential itself and the agent never holds one.",
    )
    _pp.add_argument("--port", type=int, default=7080, help="Port to listen on (default: 7080)")
    _pp.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    _pp.add_argument("--mode", choices=["observe", "enforce"], default=None,
                     help="observe=log only (default), enforce=block policy violations")
    _pp.add_argument("--workspace", default=None,
                     help="Workspace for policy + session store (default: $PRISMOR_HOME/surfaces/proxy). "
                          "Point it at a repo only to enforce that repo's policy - its instruction "
                          "files then join every evaluation")
    _pp.add_argument("--config", default=None,
                     help="Upstreams and virtual keys (default: $PRISMOR_HOME/proxy.json)")
    _pp.add_argument("--session-id", dest="session_id", default="",
                     help="Stable session id (default: fresh per process). Env: PRISMOR_SESSION_ID")
    _pp.add_argument("--agent-name", dest="agent_name", default="",
                     help="Per-instance agent name (enables the console kill-switch and per-agent policy)")
    _pp.add_argument("--judge", choices=["typesafe", "prismor", "api", "claude", "codex"], default="",
                     help="Semantic LLM judge when policy names none. typesafe = TypeSafe Jev "
                          "(needs TYPESAFE_API_KEY): typed probabilities in well under a second, "
                          "for latency-critical clients such as voice agents")
    _pp.add_argument("--judge-budget-ms", dest="judge_budget_ms", type=int, default=0,
                     help="Cap the semantic LLM judge per event (ms) unless policy sets "
                          "semantic_guard.budget_ms; over budget the heuristic decides on time. "
                          "Use for clients with a turn deadline, e.g. ElevenLabs voice agents (1500)")
    _pp.add_argument("--lock-network", dest="lock_network", action="store_true",
                     help="With `-- <agent>` on macOS: the OS refuses every connection the agent or its "
                          "subprocesses make except to this machine, so unsetting HTTPS_PROXY does not get "
                          "around the proxy. Plain http://, ssh and the agent's own sandbox do not work under it")
    _pp.add_argument("warp_command", nargs=argparse.REMAINDER,
                     help="Optional: `-- <agent> [args...]` runs the agent behind the proxy "
                          "with no base URL (HTTPS_PROXY + a local CA trusted by that agent only), "
                          "so Claude Code keeps /remote-control and connectors. Needs openssl. Or "
                          "`mint --task ID [--ttl 2h] [--max-usd 10]`: print a key that works for one task. "
                          "Or `connect <agent>...|all`, `disconnect <agent>...|all`, `status`: keep Claude Code, "
                          "Codex, Grok Build or Antigravity on the proxy")

    # ── elevenlabs: route ElevenLabs voice agents through the proxy ──────
    _elp = subparsers.add_parser(
        "elevenlabs",
        help="Route ElevenLabs voice agents through `prismor proxy` — status/connect/disconnect",
        description="ElevenLabs agents run in ElevenLabs' cloud, so the lever is their Custom LLM "
        "setting. `connect` mints a per-agent virtual key, stores it as an ElevenLabs workspace "
        "secret, points the agent at the proxy, threads each call into one Prismor session, and "
        "disables the backup LLM that would otherwise route around policy. `disconnect` restores "
        "exactly what was replaced. Reads ELEVENLABS_API_KEY.",
    )
    _el_sub = _elp.add_subparsers(dest="el_command")
    _el_sub.add_parser("status", help="Every agent: its LLM, whether Prismor governs it, backup LLM")
    _el_con = _el_sub.add_parser("connect", help="Route agents through the proxy")
    _el_con.add_argument("agent_ids", nargs="*", help="ElevenLabs agent ids")
    _el_con.add_argument("--all", action="store_true", help="Every agent in the workspace")
    _el_con.add_argument("--proxy-url", dest="proxy_url", default="",
                         help="Public https URL of `prismor proxy` (env: PRISMOR_PROXY_PUBLIC_URL)")
    _el_con.add_argument("--model", default="",
                         help="Upstream model id (default: gpt-5.6-luna)")
    _el_con.add_argument("--upstream", default="openai",
                         help="proxy.json upstream the virtual key routes to (default: openai)")
    _el_con.add_argument("--config", default=None,
                         help="proxy.json to write virtual keys into (default: $PRISMOR_HOME/proxy.json)")
    _el_con.add_argument("--turn-timeout", dest="turn_timeout", type=float, default=8.0,
                         help="Seconds ElevenLabs waits for a turn before retrying it "
                              "(cascade_timeout_seconds, 2-15; default 8, ElevenLabs' own is 4)")
    _el_con.add_argument("--refusal-text", dest="refusal_text", default="",
                         help="What the agent says when Prismor blocks a turn, in the agent's own "
                              "language and voice (default: \"Sorry, I can't do that. It's blocked "
                              "by our security policy. ...\")")
    _el_con.add_argument("--sequential-screening", dest="sequential_screening", action="store_true",
                         help="Judge each turn before the model sees it (slower first word; a "
                              "blocked prompt never leaves). Default: in parallel with the model, "
                              "reply held until the verdict")
    _el_con.add_argument("--keep-backup-llm", dest="keep_backup_llm", action="store_true",
                         help="Leave ElevenLabs' backup LLM on (Prismor cannot screen turns it serves)")
    _el_dis = _el_sub.add_parser("disconnect", help="Restore agents' original LLM settings")
    _el_dis.add_argument("agent_ids", nargs="*", help="ElevenLabs agent ids")
    _el_dis.add_argument("--all", action="store_true", help="Every agent prismor connected")
    _el_dis.add_argument("--config", default=None,
                         help="proxy.json the virtual keys were written to")

    # ── surfaces: which enforcement surfaces are governing this machine ──
    subparsers.add_parser(
        "surfaces",
        help="Show which enforcement surfaces (hooks, MCP mirror, gateway) are active",
    )

    # ── copilot-studio: Microsoft Copilot Studio threat detection helpers ──
    _cs = subparsers.add_parser(
        "copilot-studio",
        help="Microsoft Copilot Studio threat detection: print setup values (setup), screen sample requests (test)",
        description=(
            "Copilot Studio calls Prismor before every tool its agents run (served by `prismor eval-server`). "
            "`setup` prints the Entra app, federated credential and Power Platform values; "
            "`test` screens real-shaped sample requests against this workspace's policy."
        ),
    )
    _cs_sub = _cs.add_subparsers(dest="cs_command")
    _cs_setup = _cs_sub.add_parser("setup", help="Print the Entra + Power Platform values for an endpoint")
    _cs_setup.add_argument("--tenant", required=True, help="Microsoft Entra tenant id (GUID)")
    _cs_setup.add_argument("--endpoint", required=True, help="Public base URL, e.g. https://cs.example.com/copilot-studio")
    _cs_setup.add_argument("--app-id", default=None, help="Entra app (client) id, once registered")
    _cs_setup.add_argument("--json", action="store_true", help="Print the values as JSON")
    _cs_test = _cs_sub.add_parser("test", help="Screen sample tool calls in-process and print ALLOW/BLOCK")
    _cs_test.add_argument("--sample", action="append", choices=("clean", "external", "credential", "injection", "all"),
                          help="Which sample(s) (default: all)")
    _cs_test.add_argument("--workspace", default=None, help="Workspace whose policy applies (default: cwd)")
    _cs_test.add_argument("--user-messages", choices=("user", "untrusted"), default=None,
                          help="Screen the user's message as a trusted user (default) or as untrusted content")
    _cs_test.add_argument("--json", action="store_true", help="One JSON verdict per line")

    # ── chatgpt-logs: ChatGPT Enterprise compliance logs ──────────────────
    _cgl = subparsers.add_parser(
        "chatgpt-logs",
        help="Screen ChatGPT conversations from the Enterprise compliance logs and report them to the console",
        description=(
            "ChatGPT chat runs on OpenAI's servers, out of reach of a local hook. On Enterprise and Edu "
            "workspaces, `sync` pulls new CONVERSATION_MESSAGE logs, screens every message against this "
            "workspace's policy and reports findings under the `chatgpt` agent. After the fact: nothing is blocked. "
            "Needs OPENAI_COMPLIANCE_API_KEY. Run it on a schedule (cron, systemd timer)."
        ),
    )
    _cgl_sub = _cgl.add_subparsers(dest="cgl_command")
    _cgl_sync = _cgl_sub.add_parser("sync", help="Pull and screen new conversation logs")
    _cgl_sync.add_argument("--workspace-id", required=True,
                           help="ChatGPT workspace id (or an org-... API Platform org id)")
    _cgl_sync.add_argument("--workspace", default=None, help="Workspace whose policy applies (default: cwd)")
    _cgl_sync.add_argument("--since-hours", type=float, default=24,
                           help="On the first run, how far back to start (default: 24; logs are kept about 30 days)")
    _cgl_sync.add_argument("--api-base", default="https://api.chatgpt.com/v1/compliance", help=argparse.SUPPRESS)

    # ── inference-hook: Claude Inference Hooks AI-security server ──────
    def _add_ih_serve_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--port", type=int, default=7072, help="Port to listen on (default: 7072)")
        p.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1; use 0.0.0.0 behind a TLS proxy)")
        p.add_argument("--workspace", default=None, help="Workspace whose .prismor/policy.yaml is enforced (default: cwd)")
        p.add_argument("--signing-secret", default=None, help="whsec_ secret from claude.ai → Inference hooks (default: $PRISMOR_INFERENCE_HOOK_SECRET)")
        p.add_argument("--previous-signing-secret", default=None, help="Old whsec_ secret to keep accepting for ~1 min after a rotation (default: $PRISMOR_INFERENCE_HOOK_PREVIOUS_SECRET)")
        p.add_argument("--allow-unsigned", action="store_true", help="Accept unsigned requests even when a secret is set (local testing only)")
        p.add_argument("--fail-open", action="store_true", help="Allow when Prismor itself cannot decide (timeout/crash). Default: fail closed")
        p.add_argument("--mode", choices=("enforce", "observe", "shadow"), default=None, help="observe/shadow: compute the verdict, log it, return allow (default: enforce, or $PRISMOR_INFERENCE_HOOK_MODE)")
        p.add_argument("--api-key", default=None, help="Bearer key for non-Anthropic callers (default: $PRISMOR_INFERENCE_HOOK_KEY)")
        p.add_argument("--config", default=None, help="Multi-tenant config JSON: per-tenant secrets, fail posture, deny categories (default: $PRISMOR_INFERENCE_HOOK_CONFIG)")
        p.add_argument("-v", "--verbose", action="store_true", help="Log one line per verdict to stderr")

    _ih = subparsers.add_parser(
        "inference-hook",
        help="Claude Inference Hooks: run the AI security server (serve), send signed test frames (test), mint a secret",
        description=(
            "Prismor as the AI security server behind Claude Enterprise Inference Hooks. "
            "Anthropic POSTs each governed prompt (claude.ai, Claude Code, Cowork) to your URL; "
            "Prismor evaluates the transcript against your policy and answers allow or deny before the model runs."
        ),
    )
    _ih_sub = _ih.add_subparsers(dest="ih_command")
    _ih_serve = _ih_sub.add_parser("serve", help="Run the AI security server (POST any path → verdict; GET /health)")
    _add_ih_serve_args(_ih_serve)
    _ih_test = _ih_sub.add_parser("test", help="Send signed sample prompt frames to a server (or evaluate in-process) and print verdicts")
    _ih_test.add_argument("--url", default=None, help="Server URL, e.g. https://hooks.example.com/v1/inference-hook. Omit to evaluate in-process")
    _ih_test.add_argument("--secret", default=None, help="whsec_ secret to sign with (default: $PRISMOR_INFERENCE_HOOK_SECRET)")
    _ih_test.add_argument("--sample", action="append", choices=("clean", "pci", "secret", "injection", "tool-call", "config-test", "all"), help="Which built-in frame(s) to send (default: clean, pci, secret, injection, tool-call)")
    _ih_test.add_argument("--frame", default=None, help="Send this JSON file as the prompt frame instead of a sample")
    _ih_test.add_argument("--tenant", default=None, help="tenant_id to stamp on sample frames")
    _ih_test.add_argument("--application", default="claude-ai", help="source.application to stamp on samples (claude-ai, claude-code, config-test)")
    _ih_test.add_argument("--bearer", default=None, help="Send Authorization: Bearer instead of a signature")
    _ih_test.add_argument("--unsigned", action="store_true", help="Send with no signature (to verify the server rejects it)")
    _ih_test.add_argument("--timeout", default=10.0, type=float, help="HTTP timeout seconds (default 10)")
    _ih_test.add_argument("--workspace", default=None, help="Workspace for in-process evaluation (default: cwd)")
    _ih_test.add_argument("--expect", choices=("allow", "deny"), default=None, help="Exit 2 unless every verdict matches")
    _ih_test.add_argument("--json", action="store_true", help="Print raw verdict JSON")
    _ih_sub.add_parser("secret", help="Print a fresh whsec_ signing secret for local end-to-end runs")

    # Back-compat alias for the pre-1.40 command name.
    _ih_legacy = subparsers.add_parser("inference-hook-server")
    _add_ih_serve_args(_ih_legacy)

    # ── check ──────────────────────────────────────────────────────────
    check_parser = subparsers.add_parser("check", help="Quick pre-check a command or file path")
    check_parser.add_argument("value", nargs="?", help="The command string or file path to check (omit with --from-log)")
    check_parser.add_argument(
        "--type", "-t",
        choices=["command", "read", "write", "text"],
        default="command",
        help="What to check: command (default), read, write, or text "
             "(arbitrary text — use to validate agent output for PII / model-swap)",
    )
    check_parser.add_argument("--workspace", help="Workspace path for project-level policy")
    check_parser.add_argument("--explain", action="store_true",
                              help="Show, per finding, which policy layer defined the rule, "
                                   "why it resolves to observe or enforce, and its pattern")
    check_parser.add_argument("--from-log", metavar="PATH",
                              help="Replay a JSONL session log and check every event")
    check_parser.add_argument("--suggest-allowlist", action="store_true",
                              help="Print a ready-to-paste allowlist entry when a finding is produced")

    # ── semantic-check ─────────────────────────────────────────────────
    sem_parser = subparsers.add_parser(
        "semantic-check",
        help="Run the hybrid semantic prompt-injection guard on text or stdin",
    )
    sem_parser.add_argument("text", nargs="?", help="Text to analyze; omit to read stdin")
    sem_parser.add_argument(
        "--mode",
        choices=["hybrid", "heuristic", "api"],
        default="hybrid",
        help="Analysis mode: hybrid (heuristic + local LLM), heuristic-only, or API",
    )
    sem_parser.add_argument("--cli-path", help="Override the path to the Claude/Codex CLI subagent")
    sem_parser.add_argument(
        "--provider",
        choices=["claude", "codex", "api", "prismor", "typesafe"],
        help="Which login judges the uncertain zone; default: the workspace policy's "
             "settings.semantic_guard.provider",
    )
    sem_parser.add_argument(
        "--model",
        default="",
        help="litellm model id for the LLM layer (any provider); default $PRISMOR_SEMANTIC_MODEL",
    )
    sem_parser.add_argument("--json", action="store_true", help="Emit raw JSON output")

    # ── scan ──────────────────────────────────────────────────────────
    scan_parser = subparsers.add_parser("scan", help="Scan all MCP servers and skills for security risks")
    scan_parser.add_argument("--workspace", help="Workspace path")
    scan_parser.add_argument("--agent", choices=["claude", "cursor", "windsurf", "openclaw", "hermes", "codex", "copilot", "grok", "kiro", "crush", "openhands", "qwen", "continue", "goose", "muse"], help="Only scan configs for this agent")
    scan_parser.add_argument(
        "--scope",
        choices=["all", "project", "user"],
        default="all",
        help="project = configs inside the workspace only; user = host-level "
             "configs (~/.claude, ~/.cursor, ...) only; all = both (default)",
    )
    scan_parser.add_argument("--json", action="store_true", help="Output raw JSON")

    # ── deps ──────────────────────────────────────────────────────────
    deps_parser = subparsers.add_parser(
        "deps", help="Check workspace dependencies against OSV.dev, the advisory feed and the IOC list")
    deps_parser.add_argument("--workspace", help="Workspace path")
    deps_parser.add_argument("--offline", action="store_true",
                             help="Skip the OSV.dev lookup (feed + IOC list only)")
    deps_parser.add_argument("--json", action="store_true", help="Output raw JSON")

    # ── feed ──────────────────────────────────────────────────────────
    feed_parser = subparsers.add_parser(
        "feed", help="Advisory feed date and source; `feed update` downloads the latest signed feed")
    feed_parser.add_argument("feed_command", nargs="?", choices=["update"],
                             help="update: download and verify the latest feed now")
    feed_parser.add_argument("--json", action="store_true", help="Output raw JSON")

    # ── audit ──────────────────────────────────────────────────────────
    audit_parser = subparsers.add_parser(
        "audit",
        help="Full security posture audit; `audit judge` has the LLM judge review a sample of allowed calls",
    )
    audit_parser.add_argument(
        "target", nargs="?", choices=["judge"],
        help="judge: sampled after-the-fact judge review of ALLOWED tool calls in the local store",
    )
    audit_parser.add_argument("--workspace", help="Workspace path")
    audit_parser.add_argument("--fix", action="store_true", help="Auto-remediate fixable issues")
    audit_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    audit_parser.add_argument("--since", help="[judge] window to audit, e.g. 30m, 24h, 7d (default: semantic_guard.audit.window, 24h)")
    audit_parser.add_argument("--sample", type=float, help="[judge] fraction of allowed calls to judge, 0-1 (default 0.05)")
    audit_parser.add_argument("--max", type=int, dest="max_n", metavar="N", help="[judge] cap on judge calls this run (default 50)")
    audit_parser.add_argument("--dry-run", action="store_true", help="[judge] show what would be judged; no judge calls")

    # ── query / docs ────────────────────────────────────────────────────
    query_parser = subparsers.add_parser(
        "query",
        help="Read-only SQL over the local session store (sessions, events, findings, ...)",
    )
    query_parser.add_argument("sql", nargs="?", help="A SELECT / WITH / EXPLAIN statement")
    query_parser.add_argument("--schema", action="store_true", help="List tables and columns instead")
    query_parser.add_argument("--workspace", help="Workspace whose store to open (default: the shared $PRISMOR_HOME store)")
    query_parser.add_argument("--limit", type=_nonneg_int, default=200, help="Max rows (0 = no cap; default 200)")
    query_parser.add_argument("--format", choices=["json", "jsonl", "table"], default="json")
    query_parser.add_argument("--path", action="store_true", help="Print the store path and exit")

    storage_parser = subparsers.add_parser(
        "storage",
        help="What takes the space in Prismor's folder; a person can remove old session data",
    )
    storage_parser.add_argument(
        "action", nargs="?", choices=["remove", "compact"],
        help="remove: delete the sessions --older-than picks. compact: give the database's free space back to "
             "the disk. Both need a terminal and the Prismor password. Leave out to only look")
    storage_parser.add_argument("--older-than", metavar="DAYS",
                                help="Age, for example 90d (at least 7d). Without `remove` it only shows what would go")
    storage_parser.add_argument("--json", action="store_true", help="Output raw JSON")

    docs_parser = subparsers.add_parser("docs", help="Print a bundled doc page, or list them")
    docs_parser.add_argument("name", nargs="?", help="Page name, e.g. query-your-data (.md optional)")

    # ── trail ──────────────────────────────────────────────────────────
    trail_parser = subparsers.add_parser(
        "trail",
        help="Tamper-evident signed audit trail of agent actions",
        description="Verify, inspect, or checkpoint the hash-chained, "
                    "Ed25519-signed audit trail at ~/.prismor/audit/",
    )
    trail_sub = trail_parser.add_subparsers(dest="trail_command")
    trail_verify = trail_sub.add_parser(
        "verify", help="Re-walk the trail: hashes, linkage, seq, signatures")
    trail_verify.add_argument(
        "--pubkey", help="Pin verification to this base64 raw Ed25519 public key")
    trail_verify.add_argument("--json", action="store_true", help="Machine-readable report")
    trail_show = trail_sub.add_parser("show", help="Render recent trail records")
    trail_show.add_argument("--last", type=int, default=20, help="Number of records (default 20)")
    trail_export = trail_sub.add_parser(
        "export", help="Write a signed evidence pack of decisions (or --verify one)")
    trail_export.add_argument("--session", help="Only this session id")
    trail_export.add_argument("--from", dest="since", help="ISO timestamp, inclusive")
    trail_export.add_argument("--to", dest="until", help="ISO timestamp, inclusive")
    trail_export.add_argument("--out", default="evidence-pack", help="Pack directory (default evidence-pack/)")
    trail_export.add_argument("--verify", metavar="PACK", help="Verify an existing pack offline")
    trail_export.add_argument("--pubkey", help="Pin --verify to this base64 raw Ed25519 public key")
    trail_export.add_argument("--json", action="store_true", help="Machine-readable report")
    trail_checkpoint = trail_sub.add_parser(
        "checkpoint", help="Emit a signed chain-head checkpoint for external anchoring")
    trail_checkpoint.add_argument("--out", help="Write the checkpoint JSON to FILE (default stdout)")

    # ── attest ─────────────────────────────────────────────────────────
    attest_parser = subparsers.add_parser(
        "attest",
        help="Signed attestation bundle (posture + agent inventory + trail anchor)",
        description="Build or verify a signed evidence bundle an auditor can "
                    "re-verify offline.",
    )
    attest_parser.add_argument("--workspace", help="Workspace path")
    attest_parser.add_argument("--out", help="Write the bundle JSON to FILE (default stdout)")
    attest_sub = attest_parser.add_subparsers(dest="attest_command")
    attest_verify = attest_sub.add_parser("verify", help="Re-verify a bundle's hash + signature")
    attest_verify.add_argument("bundle", help="Path to a bundle JSON file")
    attest_verify.add_argument(
        "--pubkey", help="Pin verification to this base64 raw Ed25519 public key")
    attest_verify.add_argument(
        "--require-signature", action="store_true",
        help="Fail an unsigned bundle (default: accept it when its content hash matches)")
    attest_verify.add_argument("--json", action="store_true", help="Machine-readable report")
    attest_coverage = attest_sub.add_parser(
        "coverage", help="Show framework-control coverage of the active policy")
    attest_coverage.add_argument("--json", action="store_true", help="Machine-readable report")

    # ── discover ───────────────────────────────────────────────────────
    discover_parser = subparsers.add_parser(
        "discover",
        help="Sweep this host for AI agents, MCP servers and keys Prismor doesn't govern",
        description="Inventory the AI surface on this machine — coding agents, MCP "
                    "servers, and provider credentials — and flag everything running "
                    "outside Prismor's coverage. Host-local and read-only.",
    )
    discover_parser.add_argument(
        "section", nargs="?", default="all",
        help="Legacy inventories (all/agents/mcp/keys), live (agents running now, "
             "not part of all) or an inventory surface "
             "(endpoint, jetbrains, extensions, wsl, inventory, or one an installed "
             "plugin adds)",
    )
    discover_parser.add_argument("--workspace", help="Workspace path")
    discover_parser.add_argument("--json", action="store_true", help="Machine-readable report")
    discover_parser.add_argument(
        "--no-file-scan", action="store_true",
        help="Skip reading config files for embedded keys (environment variables only)")
    discover_parser.add_argument(
        "--fail-on-shadow", action="store_true",
        help="Exit 1 if any ungoverned AI surface is found (for CI)")
    discover_parser.add_argument(
        "--report", action="store_true",
        help="Send the inventory to your organization console (requires enrollment)")
    discover_parser.add_argument(
        "--quiet", action="store_true",
        help="Print nothing (used by the scheduled background refresh)")
    discover_parser.add_argument(
        "--fix", action="store_true",
        help="Govern what was found: hook unmanaged agents, move MCP servers behind "
             "the gateway, import exposed keys into Cloak")
    discover_parser.add_argument(
        "--prune", action="store_true",
        help="discover mcp: remove MCP servers that start in every session but are "
             "rarely used from the user-level config (a backup is kept; asks first)")
    discover_parser.add_argument(
        "--stop", action="store_true",
        help="discover mcp: end the running copies of MCP servers that start in every "
             "session but are rarely used (asks first; open sessions lose those tools)")
    discover_parser.add_argument(
        "--yes", "-y", action="store_true",
        help="Apply --fix without the confirmation prompt")
    discover_parser.add_argument(
        "--fix-mode", choices=["observe", "enforce"], default="observe",
        help="Mode to install newly hooked agents in (default: observe)")
    discover_parser.add_argument(
        "--format", choices=["table", "json", "ndjson"], default=None,
        help="Inventory output format (default: table on a TTY, otherwise ndjson)")
    discover_parser.add_argument("--out", help="Write inventory output to FILE")
    discover_parser.add_argument("--sink", help='Comma-separated inventory sink names from settings, or "*" for all of them')
    discover_parser.add_argument(
        "--fail-on", choices=["none", "low", "medium", "high", "critical"], default=None,
        help="Exit 1 when any inventory record is at or above this risk level")
    discover_parser.add_argument("--dry-run", action="store_true", help="Print the calls and paths without executing them")
    discover_parser.add_argument("--strict", action="store_true", help="Exit 4 when a collector returns a diagnostic")
    discover_parser.add_argument("--all-users", action="store_true", help="Scan every local profile (SYSTEM/root)")

    aibom_parser = subparsers.add_parser(
        "aibom",
        help="Export an AI bill of materials (CycloneDX 1.6): agents, models, MCP servers, plugins, skills, hooks",
    )
    aibom_parser.add_argument("--format", choices=["cyclonedx", "markdown"], default="cyclonedx",
                              help="cyclonedx (JSON, default) or markdown for people")
    aibom_parser.add_argument("--output", "-o", help="Write to this file instead of stdout")
    aibom_parser.add_argument("--workspace", help="Workspace path")

    # ── sandbox ────────────────────────────────────────────────────────
    sandbox_parser = subparsers.add_parser(
        "sandbox",
        help="OS sandbox (Seatbelt on macOS, bubblewrap on Linux) for allowed shell commands",
        description="Run allowed shell commands under the OS sandbox: writes held to the "
                    "project, credential stores hidden, network held to the egress allowlist.",
    )
    sandbox_parser.add_argument("--workspace", help="Workspace path")
    sandbox_sub = sandbox_parser.add_subparsers(dest="sandbox_command")

    sandbox_status = sandbox_sub.add_parser("status", help="Show what the sandbox allows and whether it can start here")
    sandbox_status.add_argument("--json", action="store_true", help="Output raw JSON")

    sandbox_check = sandbox_sub.add_parser("check", help="Check whether the OS sandbox can start on this host")
    # Accepted only to answer it: `sandbox check "cmd"` reads naturally, and
    # argparse's reply to a stray argument was the whole top-level usage.
    sandbox_check.add_argument("stray", nargs="*", help=argparse.SUPPRESS)

    sandbox_on = sandbox_sub.add_parser("on", help="Turn the sandbox on for this workspace")
    sandbox_on.add_argument("--workspace", help="Workspace path")

    sandbox_off = sandbox_sub.add_parser("off", help="Turn the sandbox off — commands run unconfined")
    sandbox_off.add_argument("--workspace", help="Workspace path")

    sandbox_try = sandbox_sub.add_parser("try", help="Run one command in the sandbox and explain a failure")
    sandbox_try.add_argument("sandbox_args", nargs=argparse.REMAINDER, help="Command after --")

    sandbox_run = sandbox_sub.add_parser("run", help="Run a command in the sandbox (what the hook rewrite calls)")
    sandbox_run.add_argument("sandbox_args", nargs=argparse.REMAINDER, help="Command after --, or on fd 3")

    rate_parser = subparsers.add_parser("rate", help="Inspect per-identity rolling-minute quotas")
    rate_subs = rate_parser.add_subparsers(dest="rate_command")
    rate_status = rate_subs.add_parser("status", help="Read current rate-limit usage without consuming quota")
    rate_status.add_argument("--workspace", help="Workspace path")
    rate_status.add_argument("--json", action="store_true", help="Output raw JSON")

    spend_parser = subparsers.add_parser("spend", help="Inspect spend budgets and allowed models")
    spend_subs = spend_parser.add_subparsers(dest="spend_command")
    spend_status = spend_subs.add_parser("status", help="Show each budget and what this device has spent")
    spend_status.add_argument("--workspace", help="Workspace path")
    spend_status.add_argument("--agent", help="Agent name for a per-agent budget")
    spend_status.add_argument("--json", action="store_true", help="Output raw JSON")

    # ── status ─────────────────────────────────────────────────────────
    status_parser = subparsers.add_parser(
        "status",
        help="One-shot health check: workspace, mode, hooks, cloak, latest session",
    )
    status_parser.add_argument("--workspace", help="Workspace path")
    status_parser.add_argument(
        "--all", action="store_true",
        help="Show all registered workspaces (global overview) instead of just this one",
    )
    status_parser.add_argument(
        "--days", type=int, default=7, metavar="N",
        help="With --all: show activity for the last N days (default: 7)",
    )
    status_parser.add_argument(
        "--perf", nargs="?", type=int, const=500, metavar="N",
        help="Hook latency: p50/p95 by agent and event, slowest stages and rules over the last N calls (default 500)",
    )
    status_parser.add_argument("--json", action="store_true", help="With --perf: raw JSON")

    # ── analyze ────────────────────────────────────────────────────────
    analyze = subparsers.add_parser("analyze", help="Analyze a session (or current session if no --input)")
    analyze.add_argument("file", nargs="?", help="Path to JSONL session file (same as --input). If omitted, analyzes most recent session")
    analyze.add_argument("--input", help="Path to JSONL session file (or - for stdin). If omitted, analyzes most recent session")
    analyze.add_argument("--workspace", help="Workspace path")
    analyze.add_argument("--json", action="store_true", help="Output raw JSON")
    analyze.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 format")
    analyze.add_argument("--semantic", action="store_true",
                         help="Also ask the LLM judge about uncertain events (off by default: one model call each)")

    # ── analyze-history ────────────────────────────────────────────────
    history = subparsers.add_parser(
        "analyze-history",
        help="Replay on-disk agent transcripts through the live policy engine",
    )
    history.add_argument("--workspace", help="Workspace path")
    history.add_argument(
        "--agent",
        help="Which agents' transcripts to sweep (comma-separated, or 'all')",
    )
    history.add_argument(
        "--since",
        default="30d",
        help="Only transcripts modified within this window, e.g. 7d, 90d, all (default: 30d)",
    )
    history.add_argument(
        "--max-events",
        type=int,
        default=50_000,
        help="Ceiling on evaluated events per sweep (default: 50000)",
    )
    history.add_argument(
        "--no-persist",
        action="store_true",
        help="Report only; do not write reconstructed sessions to the store",
    )
    history.add_argument("--show", help="List the individual calls matching a rule id")
    history.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if a non-empty transcript produced no events",
    )
    history.add_argument(
        "--semantic",
        action="store_true",
        help="Allow the semantic guard to run during the sweep (off by default: "
             "it would fire one LLM call per uncertain event across all history)",
    )
    history.add_argument(
        "--coverage",
        action="store_true",
        help="Report sessions that ran with no live Prismor record (ungoverned)",
    )
    history.add_argument(
        "--export-corpus",
        metavar="DIR",
        help="Write labelled rule fixtures (redacted) from the replayed events",
    )
    history.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    # ── sessions ───────────────────────────────────────────────────────
    sessions_parser = subparsers.add_parser("sessions", help="List stored sessions")
    sessions_parser.add_argument("--workspace", help="Workspace path")
    sessions_parser.add_argument("--limit", type=int, default=20, help="Max sessions to show (default: 20)")
    sessions_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    sessions_parser.add_argument("--findings-only", action="store_true", help="Only show sessions with findings")
    sessions_parser.add_argument("--global", dest="global_view", action="store_true", help="Show sessions across all registered workspaces")
    sessions_parser.add_argument("--shared", action="store_true",
                                 help="Sessions teammates shared with you (needs `prismor login`)")

    # ── session ────────────────────────────────────────────────────────
    session_parser = subparsers.add_parser(
        "session", help="Show a specific session; `session share [SESSION]` links it on the console",
        description="Show one session. `prismor session share [SESSION] [--org | --with EMAILS]` "
                    "shares it on the Prismor console (needs `prismor login`).")
    session_parser.add_argument("session_id_pos", nargs="?", help="Session ID to view (same as --session-id)")
    session_parser.add_argument("--workspace", help="Workspace path")
    session_parser.add_argument("--session-id", help="Session ID to view")
    session_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    session_parser.add_argument("--changes", action="store_true", help="Files written, commands run, and a drafted PR description")

    # ── traces (terminal browser, prismor/runtime/traces.py) ───────────
    explain_p = subparsers.add_parser(
        "explain", help="Show the last call Prismor blocked and why, or every flagged event of a session")
    explain_p.add_argument("session_id", nargs="?",
                           help="Session id (from the console or `prismor traces`); default: the last blocked call")
    explain_p.add_argument("--event", type=int, help="Explain only this event index")
    explain_p.add_argument("--json", action="store_true")
    explain_p.add_argument("--workspace", help="Workspace path")

    traces_parser = subparsers.add_parser("traces", help="Browse sessions, their event timelines and findings in the terminal")
    traces_parser.add_argument("--workspace", help="Workspace path")
    traces_parser.add_argument("--global", dest="global_view", action="store_true", help="Sessions from every workspace")
    traces_parser.add_argument("--limit", type=int, default=200, help="Max sessions to load (default: 200)")

    # ── rca / blame / friction (developer views, prismor/runtime/devlog.py) ──
    rca_parser = subparsers.add_parser("rca", help="What went wrong in a session: calls Prismor blocked, first failure, retry loops, reverts")
    rca_parser.add_argument("session_id", nargs="?", help="Session ID (default: the latest session)")
    rca_parser.add_argument("--blocks", action="store_true",
                            help="List the calls Prismor blocked across the newest 40 sessions, in every workspace")
    rca_parser.add_argument("--days", type=int, default=14, help="With --blocks: how far back to look (default: 14)")
    blame_parser = subparsers.add_parser("blame", help="Which agent session wrote this file or line, and what it was asked")
    blame_parser.add_argument("target", help="path or path:line")
    friction_parser = subparsers.add_parser("friction", help="Failures that recur across sessions, as AGENTS.md lines")
    friction_parser.add_argument("--days", type=int, default=14)
    friction_parser.add_argument("--all", action="store_true", help="Every workspace, not just this one")
    for _p in (rca_parser, blame_parser, friction_parser):
        _p.add_argument("--workspace", help="Workspace path")
        _p.add_argument("--json", action="store_true", help="Output raw JSON")
    session_parser.add_argument("share_target", nargs="?", metavar="SESSION",
                                help="With `share`: the session to share (default: this workspace's latest)")
    session_parser.add_argument("--remote", action="store_true",
                                help="Read the session from your org's console (implied by a pasted link)")
    session_parser.add_argument("--limit", type=int, help="With --remote: last N events (default 400)")
    session_parser.add_argument("--org", action="store_true",
                                help="With `share`: anyone in your org can open the link")
    session_parser.add_argument("--with", dest="share_with", metavar="EMAILS",
                                help="With `share`: comma-separated teammates to add")
    session_parser.add_argument("--public", action="store_true",
                                help="With `share`: anyone with the link, no sign-in. You run this, not your agent")

    # ── tokens ─────────────────────────────────────────────────────────
    tokens_parser = subparsers.add_parser(
        "tokens",
        help="Token usage and estimated cost: where it goes, and by day, week, month, model or project",
    )
    tokens_parser.add_argument("--workspace", help="Workspace path")
    tokens_parser.add_argument(
        "--all", action="store_true",
        help="Aggregate across all registered workspaces instead of just this one",
    )
    tokens_parser.add_argument("--hours", type=int, default=24, metavar="N", help="Look-back window in hours (default: 24)")
    tokens_parser.add_argument("--session", metavar="ID", help="Per-session usage and estimated cost (Claude Code / Codex)")
    tokens_parser.add_argument("--by", choices=["day", "week", "month", "model", "project", "agent", "session"],
                               help="Group usage and cost by this (default: day when --since or --until is set)")
    tokens_parser.add_argument("--since", metavar="YYYY-MM-DD", help="First local day to include (default: 30 days ago)")
    tokens_parser.add_argument("--until", metavar="YYYY-MM-DD", help="Last local day to include (default: today)")
    tokens_parser.add_argument("--json", action="store_true", help="Output raw JSON")

    # ── install-hooks ──────────────────────────────────────────────────
    install_parser = subparsers.add_parser("install-hooks", help="Install IDE hooks for real-time monitoring")
    install_parser.add_argument("--workspace", help="Workspace path")
    install_parser.add_argument("--agent", choices=[*_SUPPORTED_AGENTS, "all"], required=True, help="Which agent/IDE")
    install_parser.add_argument("--scope", choices=["project", "user", "global", "system"], default="project",
                                help="Hook scope (default: project). system = every user on this Linux machine (root)")
    install_parser.add_argument("--mode", choices=["observe", "enforce"], default="observe", help="observe=log only, enforce=block dangerous actions")
    install_parser.add_argument("--portable", action="store_true", help="Write a hook command with no machine-specific paths, for a config file committed to the repo and cloned onto a hosted agent's VM (needs sh)")

    # ── uninstall-hooks ────────────────────────────────────────────────
    uninstall_parser = subparsers.add_parser(
        "uninstall-hooks",
        help="Uninstall IDE hooks",
        description="Uninstall Prismor runtime-monitor hooks for an agent. For --agent claude "
        "(or all), this also removes cloaking hooks installed by `prismor cloak install` — "
        "secrets are no longer protected at the tool boundary until you re-run "
        "`prismor cloak install`.",
    )
    uninstall_parser.add_argument("--workspace", help="Workspace path")
    uninstall_parser.add_argument("--agent", choices=[*_SUPPORTED_AGENTS, "all"], required=True, help="Which agent/IDE")
    uninstall_parser.add_argument("--scope", choices=["project", "user", "global", "system"], default="project", help="Hook scope")

    # ── mcp-gateway ────────────────────────────────────────────────────
    gw_parser = subparsers.add_parser(
        "mcp-gateway",
        help="Run the Prismor MCP gateway — one MCP connector that fronts and guards all your MCP servers",
        description="Aggregates the MCP servers in --config behind a single stdio MCP server. "
        "Every tools/call is policy-evaluated before forwarding and every response is "
        "injection-scanned before the model sees it. Point your agent's .mcp.json at "
        "`prismor mcp-gateway` and move your existing mcpServers block into the gateway config "
        "(or run `prismor mcp-gateway install` to do that automatically).",
    )
    gw_parser.add_argument("action", nargs="?",
                           choices=["serve", "install", "uninstall", "login", "logout", "auth", "tools", "approve"],
                           default="serve",
                           help="serve (default) | install: move this workspace's .mcp.json servers "
                           "behind the gateway | uninstall: restore the .mcp.json backup | "
                           "login <server>: sign in to an OAuth MCP server in the browser | "
                           "logout <server>: forget its tokens | auth: sign-in status of every remote server | "
                           "tools [server]: tool definitions held for review (poisoned, or changed since "
                           "first use) | approve <server> [tool ...]: accept the reviewed definitions")
    gw_parser.add_argument("target", nargs="?", default=None,
                           help="With login/logout/tools/approve: the server name from the gateway config")
    gw_parser.add_argument("tool_names", nargs="*", default=[],
                           help="With approve: the tools to approve (default: every pending one)")
    gw_parser.add_argument("--no-browser", dest="no_browser", action="store_true",
                           help="With login: print the sign-in URL instead of opening a browser")
    gw_parser.add_argument("--callback-port", dest="callback_port", type=int, default=0,
                           help="With login: fixed loopback port for the OAuth redirect "
                           "(default: any free port; set one when forwarding it over SSH)")
    gw_parser.add_argument("--all", action="store_true",
                           help="With install: migrate every MCP config on this machine "
                                "(Claude Desktop, Cursor, VS Code, …), not just this "
                                "workspace's .mcp.json")
    gw_parser.add_argument("--config", help="Downstream servers config (.mcp.json-shaped; "
                           "default: ~/.prismor/mcp-gateway.json)")
    gw_parser.add_argument("--upstream", help="Single upstream shim mode: a URL, or a quoted command "
                           "(e.g. --upstream 'npx -y @modelcontextprotocol/server-github')")
    gw_parser.add_argument("--server", action="append",
                           help="Inline upstream as name=<url|command> (repeatable)")
    gw_parser.add_argument("--mode", choices=["observe", "enforce"], default=None,
                           help="observe=log only, enforce=block policy violations. Default: observe "
                           "when serving; install writes enforce unless --mode observe is given")
    gw_parser.add_argument("--workspace", help="Workspace path for policy + session store")
    gw_parser.add_argument("--session-id", dest="session_id", default="",
                           help="Stable session id (default: fresh per process). Hosted deployments "
                           "set this so restored session state survives gateway restarts. "
                           "Env fallback: PRISMOR_SESSION_ID")
    _add_identity_args(gw_parser)
    gw_parser.add_argument("--namespace", choices=["plain", "none"], default="plain",
                           help="plain=<server>__<tool> (default); none=raw tool names "
                           "(single-upstream shim only)")
    gw_parser.add_argument("--idle-timeout", dest="idle_timeout", type=float, default=0.0,
                           metavar="SECONDS",
                           help="Stop a stdio server after this many seconds without a call "
                                "and start it again on the next one (default: never; a "
                                "server's own \"idleTimeout\" wins)")
    gw_parser.add_argument("--mirror", action="store_true",
                           help="Also serve Prismor's mirrored built-in tools "
                                "(Bash, Read, Write, Edit, Glob, Grep). Disable the "
                                "agent's own built-ins so it uses these instead "
                                "(Claude Code: --tools \"\"; SDK: disallowed_tools) — "
                                "then every file and shell action is policy-screened "
                                "and its output redacted, including in agents that "
                                "have no hook support.")

    # ── acp ────────────────────────────────────────────────────────────
    acp_parser = subparsers.add_parser(
        "acp",
        help="Govern an ACP agent (Zed, JetBrains, …) — a stdio proxy the editor launches in its place",
        description="Run as the editor's agent command and relay Agent Client Protocol "
        "JSON-RPC to the real agent, screening terminal/create, fs/write_text_file, "
        "fs/read_text_file and session/request_permission before the editor carries them out, "
        "and scanning file and terminal output before the agent sees it. In Zed: "
        '"agent_servers": {"Claude (Prismor)": {"command": "prismor", '
        '"args": ["acp", "--", "npx", "-y", "@agentclientprotocol/claude-agent-acp"]}}',
    )
    acp_parser.add_argument("--mode", choices=["observe", "enforce"], default="enforce",
                            help="enforce=refuse policy violations (default), observe=log only")
    acp_parser.add_argument("--workspace", help="Workspace path for policy + session store "
                            "(default: each ACP session's own cwd)")
    acp_parser.add_argument("--no-audit", dest="no_audit", action="store_true",
                            help="Don't screen/record the tool calls the agent runs in-process "
                            "(use when its own Prismor hooks already record them)")
    acp_parser.add_argument("agent_command", nargs=argparse.REMAINDER,
                            help="-- followed by the agent command, e.g. -- claude-agent-acp")

    # ── mirror (governed built-ins over MCP) ───────────────────────────
    mirror_parser = subparsers.add_parser(
        "mirror",
        help="Serve Bash/Read/Write/Edit/Glob/Grep through Prismor instead of the agent's own — "
             "policy before, redaction after; on/off/status/passthrough",
        description="The mirror replaces the agent's native built-ins with Prismor-executed "
        "look-alikes served over MCP, so every shell/file action is policy-screened before it "
        "runs and its output redacted after. `on` wires it into Claude Code (MCP server + "
        "native tools denied) for the next session; `off` undoes exactly that. `prismor pause` "
        "lifts enforcement without a restart; `passthrough on` does the same for just this "
        "workspace's mirror, indefinitely.",
    )
    mirror_sub = mirror_parser.add_subparsers(dest="mirror_command")
    mirror_on_p = mirror_sub.add_parser("on", help="Wire the mirror into the agent (next session)")
    mirror_on_p.add_argument("--mode", choices=["observe", "enforce"], default="enforce",
                             help="enforce=block policy violations (default); observe=log only")
    mirror_on_p.add_argument("--agent", choices=["claude", "codex", "opencode", "claude-desktop"],
                             default=None,
                             help="Host to configure (default: opencode in a workspace set up only for "
                                  "OpenCode, else claude). claude: this project. codex: machine-wide "
                                  "(Codex reads MCP servers and features only from the user config). "
                                  "claude-desktop: the desktop app, machine-wide - adds the governed "
                                  "tools but cannot disable the app's own built-ins")
    mirror_on_p.add_argument("--allow-tools", dest="allow_tools", action="store_true",
                             help="Pre-allow every mirrored tool instead of only the ones whose "
                                  "native twin you had already allowed. Needed for headless runs "
                                  "(`claude -p`, CI), which cannot answer a permission prompt.")
    mirror_off_p = mirror_sub.add_parser("off", help="Hand the built-ins back to the agent (next session)")
    mirror_off_p.add_argument("--agent", choices=["claude", "codex", "opencode", "claude-desktop"],
                              default=None,
                              help="Host to un-configure (default: as for `mirror on`)")
    mirror_sub.add_parser("status", help="Configured? governing, paused or passing through? live gateways?")
    mirror_pt = mirror_sub.add_parser("passthrough",
                                      help="Run mirrored built-ins ungoverned (on) or governed (off) — no restart")
    mirror_pt.add_argument("state", choices=["on", "off"])
    for _mp in (mirror_on_p, mirror_off_p, mirror_pt):
        _mp.add_argument("--workspace", help="Workspace path (default: $PRISMOR_WORKSPACE, then cwd)")
    mirror_sub.choices["status"].add_argument("--workspace", help="Workspace path (default: $PRISMOR_WORKSPACE, then cwd)")

    # ── hook-dispatch (internal) ───────────────────────────────────────
    _add_hook_dispatch_parser(subparsers)

    # ── policy ─────────────────────────────────────────────────────────
    allow_parser = subparsers.add_parser(
        "allow",
        help="Make an exception to a rule that blocked you (narrowest by default)",
    )
    allow_parser.add_argument(
        "rule_id", nargs="?",
        help="Rule to make an exception for (shown in the block message)",
    )
    allow_parser.add_argument(
        "--pattern",
        help="Allow only what matches this literal/regex. Defaults to the text "
             "of the most recent block for this rule. Tag rules require a complete "
             "literal command or JSON tool/arguments object",
    )
    allow_parser.add_argument(
        "--call", metavar="REQUEST_ID",
        help="Allow the exact command this approval request holds (the id is in the block message)",
    )
    allow_parser.add_argument(
        "--expires", metavar="DURATION",
        help="Make it temporary: 30m, 2h, 7d. Without this the exception is permanent",
    )
    allow_parser.add_argument(
        "--observe", action="store_true",
        help="Broader: keep the rule but stop it blocking (still reported)",
    )
    allow_parser.add_argument(
        "--off", action="store_true",
        help="Broadest: turn the rule off in this workspace (not even reported)",
    )
    allow_parser.add_argument("--reason", help="Why this exception is safe (recorded in the file)")
    allow_parser.add_argument("--yes", action="store_true", help="Confirm a broad or floor-rule change")
    allow_parser.add_argument("--list", action="store_true", dest="list_allows",
                              help="Show the exceptions in this workspace")
    allow_parser.add_argument("--undo", metavar="ALLOW_ID|PATTERN",
                              help="Remove an exception — by entry id, or by one of its patterns")
    allow_parser.add_argument("--workspace", help="Workspace path")

    policy_parser = subparsers.add_parser("policy", help="Manage Prismor policies")
    policy_sub = policy_parser.add_subparsers(dest="policy_command")

    policy_init = policy_sub.add_parser("init", help="Create a starter policy.yaml in your workspace")
    policy_init.add_argument("--workspace", help="Workspace path")

    policy_validate = policy_sub.add_parser("validate", help="Validate a policy YAML file")
    policy_validate.add_argument("file", nargs="?", default=None,
                                 help="Path to policy.yaml (default: this workspace's .prismor/policy.yaml)")
    policy_validate.add_argument("--workspace", help="Workspace path")

    policy_show = policy_sub.add_parser("show", help="Show active policy rules (default + project overrides)")
    policy_show.add_argument("--workspace", help="Workspace path")

    policy_edit = policy_sub.add_parser("edit", help="Interactive rule toggle — select which rules to enable/disable")
    policy_edit.add_argument("--workspace", help="Workspace path")

    policy_export = policy_sub.add_parser(
        "export", help="Print the effective merged policy as JSON (stable, diffable)")
    policy_export.add_argument("--json", action="store_true",
                               help="Output raw JSON (the only format; accepted for symmetry)")
    policy_export.add_argument("--output", help="Write to PATH instead of stdout")
    policy_export.add_argument("--workspace", help="Workspace path")

    policy_test = policy_sub.add_parser("test", help="Run declarative policy tests from policy-tests.yaml")
    policy_test.add_argument("--file", help="Path to policy-tests.yaml (default: .prismor/policy-tests.yaml, or the --policy file's own tests:)")
    policy_test.add_argument("--policy", help="Test this policy file instead of the workspace's effective policy (e.g. a policy exported from the console, in CI)")
    policy_test.add_argument("--filter", help="Only run tests whose name matches this pattern (* and ? wildcards; matrix rows are named 'test [principal]')")
    policy_test.add_argument("--json", action="store_true", help="Print results as JSON")
    policy_test.add_argument("--workspace", help="Workspace path")

    policy_pack = policy_sub.add_parser("pack", help="Shared policy packs fetched from GitHub, pinned to a commit")
    pack_sub = policy_pack.add_subparsers(dest="pack_command")
    pack_add = pack_sub.add_parser("add", help="Install a pack from <owner>/<repo>[@<ref>]")
    pack_add.add_argument("spec", help="<owner>/<repo>[@<tag|branch|sha>]")
    pack_add.add_argument("--path", default="", help="Directory inside the repo that holds prismor-pack.yaml")
    pack_add.add_argument("--key", help="Ed25519 public key (PEM) to verify SHA256SUMS.sig with; pinned for updates")
    pack_add.add_argument("--require-signature", action="store_true", help="Refuse the pack unless it is signed by --key")
    pack_sub.add_parser("list", help="List installed packs")
    pack_update = pack_sub.add_parser("update", help="Re-resolve a pack's ref and show the rule-id diff before applying")
    pack_update.add_argument("name", nargs="?", help="Pack name (default: every pack)")
    pack_update.add_argument("--yes", action="store_true", help="Apply without a confirmation prompt")
    pack_remove = pack_sub.add_parser("remove", help="Uninstall a pack")
    pack_remove.add_argument("name")
    pack_show = pack_sub.add_parser("show", help="Show a pack's lock entry and rules")
    pack_show.add_argument("name")

    # ── mode (governance mode templates → policy.yaml) ─────────────────
    mode_parser = subparsers.add_parser(
        "mode", help="Named governance modes — apply a whole security posture at once")
    mode_sub = mode_parser.add_subparsers(dest="mode_command")

    mode_list_p = mode_sub.add_parser("list", help="List the available governance modes")
    mode_list_p.add_argument("--workspace", help="Workspace path")

    mode_explain_p = mode_sub.add_parser(
        "explain", help="Risk/reward preview for a mode, including its residual risk")
    mode_explain_p.add_argument("mode_id", help="Mode id (e.g. dev-safe)")
    mode_explain_p.add_argument("--workspace", help="Workspace path")

    mode_apply_p = mode_sub.add_parser(
        "apply", help="Compile a mode into .prismor/policy.yaml + .prismor/agents.yaml")
    mode_apply_p.add_argument("mode_id", help="Mode id (e.g. dev-safe)")
    mode_apply_p.add_argument("--dry-run", action="store_true",
                              help="Print the policy that would be written, and write nothing")
    mode_apply_p.add_argument("--observe", action="store_true",
                              help="Compile the posture with nothing enforcing — see what it "
                                   "would block before you let it block")
    mode_apply_p.add_argument("--force", action="store_true",
                              help="Overwrite a policy that was not generated by a mode")
    mode_apply_p.add_argument("--workspace", help="Workspace path")

    mode_show_p = mode_sub.add_parser("show", help="Show the mode this workspace runs, and any drift")
    mode_show_p.add_argument("--workspace", help="Workspace path")

    # ── tags (tool tags + tag-rule expressions) ────────────────────────
    egress_parser = subparsers.add_parser(
        "egress", help="Inspect and manage the network egress policy")
    egress_sub = egress_parser.add_subparsers(dest="egress_command")

    egress_show_p = egress_sub.add_parser("show", help="Effective egress policy and its source")
    egress_show_p.add_argument("--workspace", help="Workspace path")

    egress_report_p = egress_sub.add_parser(
        "report", help="Destinations recorded sessions contacted + current verdicts")
    egress_report_p.add_argument("--last", type=int, default=20,
                                 help="How many recent sessions to scan (default 20)")
    egress_report_p.add_argument("--fail-on-block", action="store_true",
                                 help="Exit 1 if any recorded destination would be blocked")
    egress_report_p.add_argument("--workspace", help="Workspace path")

    egress_test_p = egress_sub.add_parser(
        "test", help="Dry-run a URL, host, or whole shell command against the policy")
    egress_test_p.add_argument("target", nargs="+",
                               help='URL/host, or a command in quotes (e.g. "curl https://x.com")')
    egress_test_p.add_argument("--agent", default="",
                               help="Evaluate as this registered agent (per-agent overrides)")
    egress_test_p.add_argument("--workspace", help="Workspace path")

    egress_allow_p = egress_sub.add_parser("allow", help="Add hosts to settings.egress.allow")
    egress_allow_p.add_argument("host", nargs="+", help="Host, wildcard, IP, or CIDR")
    egress_allow_p.add_argument("--reason", default="", help="Why this destination is approved")
    egress_allow_p.add_argument("--workspace", help="Workspace path")

    egress_deny_p = egress_sub.add_parser("deny", help="Add hosts to settings.egress.deny")
    egress_deny_p.add_argument("host", nargs="+", help="Host, wildcard, IP, or CIDR")
    egress_deny_p.add_argument("--reason", default="", help="Why this destination is refused")
    egress_deny_p.add_argument("--workspace", help="Workspace path")

    egress_rm_p = egress_sub.add_parser("rm", help="Remove hosts from both egress lists")
    egress_rm_p.add_argument("host", nargs="+", help="Host as written in the policy")
    egress_rm_p.add_argument("--workspace", help="Workspace path")

    egress_enable_p = egress_sub.add_parser("enable", help="Turn on egress screening")
    egress_enable_p.add_argument("--workspace", help="Workspace path")

    egress_disable_p = egress_sub.add_parser("disable", help="Turn off egress screening")
    egress_disable_p.add_argument("--workspace", help="Workspace path")

    egress_mode_p = egress_sub.add_parser("mode", help="Set observe or enforce")
    egress_mode_p.add_argument("value", choices=["observe", "enforce"])
    egress_mode_p.add_argument("--workspace", help="Workspace path")

    egress_default_p = egress_sub.add_parser(
        "default", help="Verdict when no entry matches (deny = strict allowlist)")
    egress_default_p.add_argument("value", choices=["allow", "deny"])
    egress_default_p.add_argument("--workspace", help="Workspace path")

    egress_migrate_p = egress_sub.add_parser(
        "migrate", help="Move a legacy settings.egress_allowlist into settings.egress")
    egress_migrate_p.add_argument("--workspace", help="Workspace path")

    egress_request_p = egress_sub.add_parser(
        "request", help="Ask your org's admins to allow a host (shows in the console's Requests)")
    egress_request_p.add_argument("host", help="Host or wildcard, e.g. www.linkedin.com or *.linkedin.com")
    egress_request_p.add_argument("--reason", default="", help="Why you need it (required)")
    egress_request_p.add_argument("--workspace", help="Workspace path")

    tags_parser = subparsers.add_parser(
        "tags", help="Tag tools/MCPs and write tag-rules (policy as code)")
    tags_sub = tags_parser.add_subparsers(dest="tags_command")

    tags_list_p = tags_sub.add_parser("list", help="Tools seen in sessions + resolved tags + tier")
    tags_list_p.add_argument("--last", type=int, default=50, help="How many recent sessions to scan")
    tags_list_p.add_argument("--workspace", help="Workspace path")

    tags_set_p = tags_sub.add_parser("set", help="Tag a tool (writes .prismor/policy.yaml)")
    tags_set_p.add_argument("tool", help="Tool name or glob (e.g. mcp__crm__*)")
    tags_set_p.add_argument("tag", nargs="+", help="One or more tags")
    tags_set_p.add_argument("--workspace", help="Workspace path")

    tags_rm_p = tags_sub.add_parser("rm", help="Remove a tool's explicit tag mapping")
    tags_rm_p.add_argument("tool", help="Tool name/glob as written in the policy")
    tags_rm_p.add_argument("tag", nargs="?", help="Remove only this tag (default: whole mapping)")
    tags_rm_p.add_argument("--workspace", help="Workspace path")

    tags_rules_p = tags_sub.add_parser("rules", help="List/add/remove tag-rule expressions")
    tags_rules_p.add_argument("rules_action", nargs="?", default="list",
                              choices=["list", "add", "rm"])
    tags_rules_p.add_argument("expr", nargs="?",
                              help='Rule expression (add) or index/text (rm), e.g. "untrusted_content then egress.offlist -> block"')
    tags_rules_p.add_argument("--workspace", help="Workspace path")

    tags_prov_p = tags_sub.add_parser(
        "provenance",
        help="Show which agent wrote the artifacts other agents are reading")
    tags_prov_p.add_argument(
        "path", nargs="?",
        help="Limit to one file (default: every recorded artifact)")

    tags_edit_p = tags_sub.add_parser("edit", help="Interactive wizard: tag tools + author rules")
    tags_edit_p.add_argument("--workspace", help="Workspace path")

    tags_contracts_p = tags_sub.add_parser(
        "contracts", help="List tool contracts (what a result does to the session, what a call requires)")
    tags_contracts_p.add_argument("--workspace", help="Workspace path")

    tags_label_p = tags_sub.add_parser(
        "label", help="Show a session's label (audience + trust) and the calls that narrowed it")
    tags_label_p.add_argument("session", nargs="?", help="Session id (default: the most recent)")
    tags_label_p.add_argument("--workspace", help="Workspace path")

    tags_cov_p = tags_sub.add_parser(
        "coverage", help="Per MCP server: tools with a contract, with tags only, with neither")
    tags_cov_p.add_argument("--last", type=int, default=50, help="How many recent sessions to scan")
    tags_cov_p.add_argument("--json", action="store_true", help="Print the report as JSON")
    tags_cov_p.add_argument("--workspace", help="Workspace path")

    tags_lint_p = tags_sub.add_parser("lint", help="Validate rule expressions and contracts in a policy file")
    tags_lint_p.add_argument("file", nargs="?", help="Policy file (default: .prismor/policy.yaml)")
    tags_lint_p.add_argument("--workspace", help="Workspace path")

    tags_test_p = tags_sub.add_parser("test", help="Dry-run tag rules against recorded session logs")
    tags_test_p.add_argument("--session", help="Replay one specific session id")
    tags_test_p.add_argument("--last", type=int, default=5, help="Replay the N most recent sessions (default 5)")
    tags_test_p.add_argument("--rule", action="append", default=[],
                             help="Extra candidate rule expression (repeatable, what-if)")
    tags_test_p.add_argument("--fail-on-hit", action="store_true", help="Exit 1 if any rule would fire")
    tags_test_p.add_argument("--workspace", help="Workspace path")

    # ── enroll / device identity (enterprise control plane) ─────────────
    # ── login ──────────────────────────────────────────────────────────
    login_parser = subparsers.add_parser(
        "login",
        help="Sign in and connect this machine to the Prismor API (1,000 free verdicts/month)",
    )
    login_parser.add_argument("--no-browser", action="store_true",
                              help="Print the approval link instead of opening a browser")
    login_parser.add_argument("--label", help="Name for this machine (default: hostname)")
    login_parser.add_argument("--api-base", help="Control-plane base URL (default: $PRISMOR_API_BASE)")
    login_parser.add_argument("--force", action="store_true",
                              help="Replace the identity already stored on this machine")
    login_parser.add_argument("--set-judge", action="store_true",
                              help="Also set semantic_guard.provider: prismor for this workspace")

    enroll_parser = subparsers.add_parser(
        "enroll",
        help="Enroll this machine against a Prismor org for central observability + policy",
    )
    enroll_parser.add_argument("token", nargs="?", help="One-time enrollment token from the Prismor dashboard")
    enroll_parser.add_argument("--token", dest="token_flag", help="Enrollment token (alternative to positional)")
    enroll_parser.add_argument("--token-file", help="Read the enrollment token from a file (default: $PRISMOR_ENROLL_TOKEN)")
    enroll_parser.add_argument("--label", help="Human-readable device label (default: hostname)")
    enroll_parser.add_argument("--api-base", help="Control-plane base URL (default: $PRISMOR_API_BASE)")

    subparsers.add_parser("enroll-status", help="Show this machine's enrollment status")
    sync_p = subparsers.add_parser(
        "system-sync",
        help="System install: pull org policy and upload every user's telemetry (admin; runs on a timer)")
    sync_p.add_argument("--quiet", action="store_true", help="Print only errors (for the timer)")

    wsl_p = subparsers.add_parser(
        "wsl-sync",
        help="Windows system install: install or repair Prismor inside the signed-in user's running "
             "WSL2 distros (run every 10 minutes by the 'Prismor WSL Sync' task)",
    )
    wsl_p.add_argument("--force", action="store_true", help="Run now instead of waiting 10 minutes since the last pass")
    wsl_p.add_argument("--json", action="store_true", help="Print the per-distro report as JSON")
    wsl_p.add_argument("--quiet", action="store_true", help="Print only warnings (for the task)")

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Health-check every runtime subsystem: hooks, policy, remote policy signature, enrollment, telemetry sink, chain state",
    )
    doctor_parser.add_argument("--json", action="store_true", help="Machine-readable output (exit 0 iff all checks pass)")
    doctor_parser.add_argument("--self-test", action="store_true",
                               help="Run recognized dispatchers with synthetic allow/block events in disposable state")

    subparsers.add_parser("logout", help="Sign out / un-enroll this machine (undoes `login` or `enroll`: device identity + cached remote policy)")

    pause_p = subparsers.add_parser("pause", help="Pause local ENFORCEMENT for 24h (observe mode stays on); --indefinite until `prismor resume`")
    pause_p.add_argument("--for", dest="duration", metavar="DURATION",
                         help="Auto-resume after this long, e.g. 30m, 2h, 1d (default: 24h)")
    pause_p.add_argument("--reason", help="Why you're pausing — shown in the console next to the device")
    pause_p.add_argument("--indefinite", action="store_true",
                         help="Stay paused until `prismor resume` (floor rules stay on). Same as the older `pause-hard`.")
    pause_p.add_argument("--hard", action="store_true",
                         help="Lift the floor rules too (destructive commands, secret exfiltration, ...), "
                              "and let agents edit Prismor itself. Needs a terminal and the unlock password.")
    pause_hard_p = subparsers.add_parser(
        "pause-hard",
        help="(alias of `pause --indefinite`) Pause local ENFORCEMENT until `prismor resume`",
    )
    pause_hard_p.add_argument("--reason", help="Why you're pausing — shown in the console next to the device")
    subparsers.add_parser("resume", help="Resume enforcement after `prismor pause`")

    unlock_p = subparsers.add_parser(
        "unlock",
        help="Open a short window in which the agent may edit Prismor's own policy "
             "(asks for your unlock password)",
    )
    unlock_p.add_argument("--for", dest="duration", metavar="DURATION",
                          help="How long to stay unlocked, e.g. 5m (default: 3m)")
    unlock_p.add_argument("--status", action="store_true",
                          help="Show whether a window is open and how long is left")
    unlock_p.add_argument("--set-password", action="store_true", dest="set_password",
                          help="Set or change the unlock password")
    unlock_p.add_argument("--system-password", action="store_true", dest="system_password",
                          help="With --set-password: verify against your operating system "
                               "account password instead of storing a Prismor one")
    unlock_p.add_argument("--forget", action="store_true",
                          help="Remove the unlock password entirely (self-edit stays blocked); "
                               "asks for it, or this computer's password")
    unlock_p.add_argument("--reset-password", action="store_true", dest="reset_password",
                          help="Forgot the unlock password? Replace it using this computer's password")
    unlock_p.add_argument("--harden", action="store_true",
                          help="Anchor the unlock key in a root- or admin-owned file (one sudo or UAC prompt) so nothing "
                               "running as you, an agent included, can replace the password")
    unlock_p.add_argument("--workspace", help="Workspace path")
    subparsers.add_parser("lock", help="Close the self-edit window opened by `prismor unlock`")

    approvals_p = subparsers.add_parser(
        "approvals", help="List blocked actions waiting for you; approve or deny one, once")
    approvals_p.add_argument("action", nargs="?", choices=["list", "approve", "deny", "stats"], default="list")
    approvals_p.add_argument("--since", default="all", help="With stats: window such as 30d, 12h (default: all kept)")
    approvals_p.add_argument("id", nargs="?", help="Request id from the block message")
    approvals_p.add_argument("--all", action="store_true", help="With list: include decided and used requests")
    approvals_p.add_argument("--json", action="store_true", help="Machine-readable output")
    approvals_p.add_argument("--for", dest="for_", metavar="DURATION",
                             help="With approve: let the same call run again for this long (e.g. 1h, 8h; max 24h)")
    approvals_p.add_argument("--same-tool", action="store_true",
                             help="With approve and --for: also allow the agent's other calls to this tool that go "
                                  "to the same place, until it reads anything else (max 2h; only where the block offers it)")

    workspace_p = subparsers.add_parser("workspace", help="Show or set whether this workspace is org-managed or personal")
    workspace_p.add_argument("action", nargs="?", choices=["managed", "personal", "auto"], help="managed = report to org; personal = local-only; auto = let org patterns decide")
    exempt_p = subparsers.add_parser("exempt", help="Request an admin exemption (rule relaxation) for this repo")
    exempt_p.add_argument("action", nargs="?", choices=["request"], default="request", help="request an exemption")
    exempt_p.add_argument("--reason", help="Why this repo needs the exemption (required)")

    hp = subparsers.add_parser("hosted-proxy", help="Put an app behind the Prismor-hosted proxy (no install next to it)")
    hp_sub = hp.add_subparsers(dest="hp_cmd", required=True)
    hp_c = hp_sub.add_parser("connect", help="Create an agent key, store the app's provider key, rewrite its env file")
    hp_c.add_argument("name", help='Agent name, e.g. "support-bot"')
    hp_c.add_argument("--env-file", help="The app's env file: read the provider key from it, rewrite it in place (e.g. .env)")
    hp_c.add_argument("--base-env", default="OPENAI_BASE_URL", help="Variable the app reads its base URL from (default OPENAI_BASE_URL)")
    hp_c.add_argument("--key-env", default="OPENAI_API_KEY", help="Variable the app reads its API key from (default OPENAI_API_KEY)")
    hp_c.add_argument("--endpoint", help="Endpoint the app calls now, if --base-env is not set (any OpenAI-compatible URL)")
    hp_c.add_argument("--provider", choices=["openai", "anthropic", "gemini"], help="Provider when there is no endpoint (default openai)")

    # ── sweep ──────────────────────────────────────────────────────────
    sweep_parser = subparsers.add_parser("sweep", help="Scan AI tool configs for leaked secrets, redact with encrypted vault")
    sweep_parser.add_argument("--redact", action="store_true", help="Redact found secrets and save originals to encrypted vault")
    sweep_parser.add_argument("--clean", action="store_true", help="Delete residue files containing secrets (vault backup first)")
    sweep_parser.add_argument("--restore", action="store_true", help="Restore secrets from the encrypted vault")
    sweep_parser.add_argument("--show-vault", action="store_true", help="Show vault contents (requires passphrase)")
    sweep_parser.add_argument("--include-weak", action="store_true",
                              help="With --redact or --clean: also act on possible secrets that are not in a known vendor's key format")
    sweep_parser.add_argument("--purge", action="store_true", help="With --redact: skip vault, no recovery possible")
    sweep_parser.add_argument("--all", action="store_true", help="With --restore: restore all entries")
    sweep_parser.add_argument("--file", help="With --restore: restore only this file")
    sweep_parser.add_argument("--stop-hook", action="store_true", help=argparse.SUPPRESS)  # sweep-on-stop.sh
    sweep_parser.add_argument("paths", nargs="*", help="Directories to scan (default: AI tool config dirs)")
    sweep_parser.add_argument("--dirs", nargs="+", help="(deprecated) Same as positional paths")

    # ── cloak ──────────────────────────────────────────────────────────
    cloak_parser = subparsers.add_parser(
        "cloak",
        help="Secret prevention layer — cloak/decloak secrets at the tool boundary",
    )
    cloak_sub = cloak_parser.add_subparsers(dest="cloak_command")

    t_install = cloak_sub.add_parser("install", help="Install secret-cloaking hooks for supported agents")
    t_install.add_argument("--agent", choices=["claude", "hermes", "all"], default="claude",
                           help="Agent to install cloaking for (default: claude)")
    t_install.add_argument("--workspace", help="Workspace path")
    t_install.add_argument("--scope", choices=["project", "user", "global"], default="project",
                           help="Hook scope (default: project)")
    t_install.add_argument("--no-userprompt-guard", action="store_true",
                           help="Skip the UserPromptSubmit soft-block hook (use a clipboard filter instead)")
    t_install.add_argument("--no-secret-guard", action="store_true",
                           help="Omit the PreToolUse detect-and-block hook for raw secrets in tool calls")
    t_install.add_argument("--no-read-guard", action="store_true",
                           help="Omit the PreToolUse hook that denies reading files containing a registered secret")
    t_install.add_argument("--no-env-guard", action="store_true",
                           help="Omit the PreToolUse hook that denies reading .env-style files whose entries "
                                "are not yet imported into the vault (prismor cloak add --env-file)")
    t_install.add_argument("--sweep-on-stop", action="store_true",
                           help="Also check the session transcript for secrets after each turn, and warn if one is there")
    t_install.add_argument("--exec-wrap", action="store_true",
                           help="Claude Code, macOS/Linux: scrub Bash output through CLAUDE_CODE_SHELL_PREFIX "
                                "so calls are not rewritten (auto mode refuses some rewritten calls)")

    t_uninstall = cloak_sub.add_parser("uninstall", help="Remove secret-cloaking hooks")
    t_uninstall.add_argument("--agent", choices=["claude", "hermes", "all"], default="claude",
                             help="Agent to remove cloaking for (default: claude)")
    t_uninstall.add_argument("--workspace", help="Workspace path")
    t_uninstall.add_argument("--scope", choices=["project", "user", "global"], default="project",
                             help="Hook scope (default: project)")

    t_add = cloak_sub.add_parser("add", help="Register one secret or import all entries from a dotenv file")
    t_add.add_argument("name", nargs="?", help="Placeholder name (used as @@SECRET:name@@ in tool calls)")
    t_add.add_argument("--from-file", dest="value_file",
                       help="Read value from this file (otherwise read from stdin / hidden prompt)")
    t_add.add_argument("--env-file", dest="env_file",
                       help="Import every KEY=VALUE entry from this dotenv file as @@SECRET:KEY@@")
    t_add.add_argument("--from-ref", dest="ref", metavar="REF",
                       help="Fetch the value from a secret manager: op://vault/item/field (1Password), "
                            "okta-pam://team/resource_group/project/secret_id[#field] (Okta Privileged Access), "
                            "agentcore://region/workload/provider (AWS AgentCore Identity), "
                            "vault://mount/path[#field] or openbao://… (HashiCorp Vault / OpenBao KV), "
                            "infisical://project_id/env[/folder]/NAME (Infisical), "
                            "aws-sm://region/secret_id[#field] (AWS Secrets Manager). "
                            "Only the reference is kept; `prismor cloak sync` fetches it again. "
                            "Or a credential minted for each command and revoked after it: "
                            "aws-sts://region/role_arn, "
                            "github-app://app_id/installation_id?key=NAME&permissions=contents:read&repos=a,b, "
                            "vault-lease://mount/path (Vault dynamic secrets)")
    t_add.add_argument("--host", dest="hosts", action="append", metavar="HOST",
                       help="Only send this secret to HOST (repeatable; *.example.com for subdomains). "
                            "A bound secret is decloaked only into a curl/wget/http/xh call to these hosts")

    t_hosts = cloak_sub.add_parser(
        "hosts", help="Show or set the hosts a secret may be sent to (changing them needs a terminal)")
    t_hosts.add_argument("name", help="Placeholder name")
    t_hosts.add_argument("set_hosts", nargs="*", metavar="HOST",
                         help="Replace the list with these hosts (*.example.com for subdomains)")
    t_hosts.add_argument("--any", action="store_true", help="Remove the binding: any command may use it")

    cloak_sub.add_parser("list", help="List registered placeholder names (never values)")
    t_sync = cloak_sub.add_parser("sync", help="Fetch secrets added with --from-ref again (after a rotation)")
    t_sync.add_argument("names", nargs="*", help="Only these placeholder names (default: all)")

    t_remove = cloak_sub.add_parser("remove", help="Delete a registered secret")
    t_remove.add_argument("name", help="Placeholder name to remove")

    t_status = cloak_sub.add_parser("status", help="Show whether cloaking hooks are installed")
    t_status.add_argument("--workspace", help="Workspace path")
    t_status.add_argument("--scope", choices=["project", "user", "global"], default=None,
                          help="Hook scope (default: whichever scope the hooks are installed in)")

    t_run = cloak_sub.add_parser(
        "run",
        help="Run a command with @@SECRET:name@@ placeholders resolved and output scrubbed",
    )
    t_run.add_argument("cloak_run_command", nargs=argparse.REMAINDER,
                       help="Command to execute; use `--` before the command")

    t_pattern = cloak_sub.add_parser(
        "pattern", help="Manage secret-detection regexes (built-in + custom)")
    pattern_sub = t_pattern.add_subparsers(dest="pattern_command")
    pattern_sub.add_parser("list", help="List built-in and custom patterns (default)")
    p_add = pattern_sub.add_parser("add", help="Add a custom detection regex (POSIX ERE)")
    p_add.add_argument("regex", help="Regex to detect, e.g. 'mycorp_[0-9a-f]{32}'")
    p_remove = pattern_sub.add_parser("remove", help="Remove a custom detection regex")
    p_remove.add_argument("regex", help="Exact custom regex to remove")

    # ── canary ─────────────────────────────────────────────────────────
    canary_parser = subparsers.add_parser(
        "canary",
        help="Plant and manage honey-token credentials (canarytokens)",
    )
    canary_sub = canary_parser.add_subparsers(dest="canary_command")

    c_plant = canary_sub.add_parser("plant", help="Plant a canarytoken at PATH")
    c_plant.add_argument("path", help="Where to plant the canary")
    c_plant.add_argument("--type", choices=["aws", "ssh", "env", "generic"],
                         default="generic", help="Template (default: generic)")
    c_plant.add_argument("--webhook", help="URL to POST on access (optional)")
    c_plant.add_argument("--force", action="store_true", help="Overwrite if path exists")

    canary_sub.add_parser("list", help="List registered canaries (markers redacted)")

    c_remove = canary_sub.add_parser("remove", help="Remove a canary by id or path")
    c_remove.add_argument("identifier", help="Canary id or path")

    canary_sub.add_parser("status", help="Summary of registered canaries and recent hits")

    # ── scope ─────────────────────────────────────────────────────────
    scope_parser = subparsers.add_parser(
        "scope",
        help="Manage session-scoped agent rules",
    )
    scope_sub = scope_parser.add_subparsers(dest="scope_command")

    scope_show = scope_sub.add_parser("show", help="Show active scoped rules for a session")
    scope_show.add_argument("session_id_pos", nargs="?", metavar="SESSION_ID", help="Session ID (default: list all active)")
    scope_show.add_argument("--session-id", dest="session_id", help=argparse.SUPPRESS)

    scope_edit = scope_sub.add_parser("edit", help="Edit scoped rules in $EDITOR")
    scope_edit.add_argument("session_id", help="Session ID to edit (or `latest`, or a unique prefix)")

    scope_clear = scope_sub.add_parser("clear", help="Remove scoped rules for a session")
    scope_clear.add_argument("session_id", help="Session ID to clear (or `latest`, or a unique prefix)")

    scope_sub.add_parser("list", help="List all sessions with active scoped rules")

    # ── learn ─────────────────────────────────────────────────────────
    learn_parser = subparsers.add_parser(
        "learn",
        help="Analyze session history and propose new rules or improvements",
    )
    learn_parser.add_argument("--min-support", type=int, default=3,
                              help="Minimum occurrences for pattern mining (default: 3)")
    learn_parser.add_argument("--fp-threshold", type=int, default=5,
                              help="Dismissal count to flag false positives (default: 5)")
    learn_parser.add_argument("--json", action="store_true", dest="json_output",
                              help="Output raw JSON instead of formatted report")
    learn_parser.add_argument("--apply", metavar="ID", type=int,
                              help="Accept a candidate rule, or a drafted exception (asks for the Prismor password)")
    learn_parser.add_argument("--reject", metavar="ID", type=int,
                              help="Reject a candidate rule or a drafted exception")
    learn_parser.add_argument("--candidates", action="store_true",
                              help="List pending candidate rules and drafted exceptions")
    learn_parser.add_argument("--console", action="store_true",
                              help="First pull the reviewers' true/false-positive labels from the org console")

    rfp = subparsers.add_parser(
        "report-fp",
        help="Report a block as a likely false positive, for a human to review on the console",
    )
    rfp.add_argument("event_id", help="The event id from the block message (evt_...)")
    rfp.add_argument("--reason", required=True, help="Why you think the block was wrong")

    # ── iam ──────────────────────────────────────────────────────────────
    iam_parser = subparsers.add_parser(
        "iam",
        help="Manage agent IAM identities and permission profiles",
    )
    iam_subs = iam_parser.add_subparsers(dest="iam_subcommand")

    iam_subs.add_parser("list", help="List all defined agent identities")

    iam_init = iam_subs.add_parser("init", help="Create a starter iam.yaml config")
    iam_init.add_argument(
        "--scope",
        choices=["global", "project", "user"],
        default="global",
        help="Write to ~/.prismor/iam.yaml (global) or .prismor/iam.yaml (project)",
    )

    iam_show = iam_subs.add_parser("show", help="Show permission profile for an agent identity")
    iam_show.add_argument("agent_id", help="Agent identity name")

    iam_check = iam_subs.add_parser("check", help="Test whether an agent identity can perform an action")
    iam_check.add_argument("agent_id", help="Agent identity name")
    iam_check.add_argument(
        "--type",
        choices=["command", "read", "write", "network"],
        default="command",
        help="Event type to test (default: command)",
    )
    iam_check.add_argument("--value", required=True, help="Value to test (command, path, or URL)")

    # ── agents ───────────────────────────────────────────────────────────
    agents_parser = subparsers.add_parser(
        "agents",
        help="Manage named agent instances (kill-switch, mode, IAM profile)",
    )
    agents_subs = agents_parser.add_subparsers(dest="agents_subcommand")

    agents_subs.add_parser("list", help="List all known named agents")

    agents_show = agents_subs.add_parser("show", help="Show control settings for a named agent")
    agents_show.add_argument("agent_name", help="Agent instance name")

    agents_set = agents_subs.add_parser("set", help="Update control settings for a named agent")
    agents_set.add_argument("agent_name", help="Agent instance name")
    agents_set_group = agents_set.add_mutually_exclusive_group()
    agents_set_group.add_argument("--enabled", action="store_true", dest="enabled", default=False,
                                  help="Enable the agent (lift kill-switch)")
    agents_set_group.add_argument("--disabled", action="store_true", dest="disabled", default=False,
                                  help="Disable the agent (kill-switch: all tool calls blocked)")
    agents_set.add_argument(
        "--mode",
        choices=["observe", "enforce"],
        default=None,
        help="Per-agent mode override (observe or enforce)",
    )
    agents_set.add_argument(
        "--clear-iam-profile", action="store_true", dest="clear_iam_profile", default=False,
        help="Remove the IAM profile binding (use instead of an empty --iam-profile)",
    )
    agents_set.add_argument(
        "--iam-profile",
        dest="iam_profile",
        default=None,
        metavar="PROFILE",
        help="Bind agent to an IAM profile (empty string to clear)",
    )

    # ── setup ────────────────────────────────────────────────────────────
    setup_parser = subparsers.add_parser(
        "setup",
        help="Interactive onboarding wizard — pick mode, select agents, enable cloaking, choose scope",
        epilog=(
            "AI agents: run `prismor setup` with no flags first. With no terminal it installs "
            "nothing and prints the questions to ask the user (mode, cloaking, scope, agents) "
            "plus the exact command for their answers. Outside an agent (scripts, CI), a bare run "
            "with no terminal installs the defaults. Don't pick these for the user: "
            "--scope global changes every project on the machine."
        ),
    )
    setup_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        metavar="TARGET_DIR",
        help="Workspace directory to configure (default: current directory)",
    )
    setup_parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Skip TUI; read settings from flags or env vars (PRISMOR_MODE, PRISMOR_CLOAK)",
    )
    setup_parser.add_argument(
        "--backfill",
        dest="backfill",
        action="store_true",
        default=None,
        help="After setup, reconstruct past agent activity from on-disk transcripts",
    )
    setup_parser.add_argument(
        "--no-backfill",
        dest="backfill",
        action="store_false",
        help="Skip the post-setup offer to reconstruct past agent activity",
    )
    setup_parser.add_argument(
        "--mode",
        choices=["observe", "enforce"],
        default=None,
        help="Enforcement mode (non-interactive only; default: observe)",
    )
    setup_parser.add_argument(
        "--agents",
        default=None,
        metavar="AGENT[,AGENT…]",
        help="Comma-separated agents to hook (non-interactive only): claude,cursor,windsurf,codex,…",
    )
    setup_parser.add_argument(
        "--scope",
        choices=["project", "global", "user"],
        default=None,
        help="project = hooks in ./.claude only; global = ~/.claude, guards every workspace "
             "(recommended for an enrolled device — no unguarded directories)",
    )
    setup_parser.add_argument(
        "--system",
        action="store_true",
        help="Machine-wide install for every user (Linux, run as root; for MDM / config "
             "management). Hooks go where each agent reads admin policy, and policy, pause "
             "and unlock become root-only. Takes --mode/--recommended/--enforce-rules/--agents",
    )
    # Two flags, not BooleanOptionalAction: that needs Python 3.9.
    setup_parser.add_argument(
        "--wsl", dest="wsl", action="store_const", const=True, default=None,
        help="With --system on Windows: install Prismor inside each running WSL2 distro "
             "(the default; system-sync re-checks every 10 minutes)",
    )
    setup_parser.add_argument(
        "--no-wsl", dest="wsl", action="store_const", const=False,
        help="With --system on Windows: leave WSL distros alone. A re-run of setup keeps "
             "whichever of --wsl/--no-wsl was last given",
    )
    setup_parser.add_argument(
        "--enforce-rules",
        default=None,
        metavar="RULE[,RULE…]",
        help="Which rules block, for --mode enforce (non-interactive only). "
             "Enforce with no selection detects and reports but blocks nothing",
    )
    setup_parser.add_argument(
        "--recommended",
        action="store_true",
        help="Select the recommended rule set (safety floor + default block categories) "
             "for --mode enforce, instead of naming rules with --enforce-rules",
    )
    setup_parser.add_argument(
        "--cloak",
        dest="cloak",
        action="store_true",
        default=None,
        help="Enable secret cloaking (non-interactive only)",
    )
    setup_parser.add_argument(
        "--no-cloak",
        dest="cloak",
        action="store_false",
        help="Disable secret cloaking (non-interactive only)",
    )
    setup_parser.add_argument(
        "--judge",
        choices=["heuristic", "claude", "codex", "typesafe", "api", "prismor"],
        default=None,
        help="Which model judges text in the semantic layer: heuristic (no LLM), claude (Claude Code "
             "CLI) or codex (Codex CLI) for uncertain events before a tool runs, typesafe ($TYPESAFE_API_KEY), api "
             "(OpenAI/Gemini/Anthropic key, or any litellm model), prismor (hosted judge on this "
             "device's enrollment). Unset: nothing is written, and the hooks use an API judge when "
             "a provider key is in the environment, else heuristics "
             "(non-interactive only; $PRISMOR_JUDGE)",
    )
    setup_parser.add_argument(
        "--judge-model",
        default=None,
        metavar="MODEL",
        help="Model id for --judge; blank = that CLI's default ($PRISMOR_JUDGE_MODEL)",
    )

    update_parser = subparsers.add_parser(
        "update",
        help="Check for and install the latest prismor from PyPI",
    )
    update_parser.add_argument(
        "--check",
        dest="check_only",
        action="store_true",
        help="Show available update without installing",
    )

    # ── skills ────────────────────────────────────────────────────────────
    skills_parser = subparsers.add_parser(
        "skills",
        help="Installed-skill audit: what SKILL.md files instruct, TOFU baselines, remote sources",
    )
    skills_subs = skills_parser.add_subparsers(dest="skills_subcommand")
    skills_audit = skills_subs.add_parser("audit", help="Scan every installed SKILL.md (exit 1 if changed/flagged)")
    skills_audit.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")
    skills_audit.add_argument("--json", action="store_true", help="Machine-readable output")
    skills_approve = skills_subs.add_parser("approve", help="Accept a NEW/CHANGED skill after review")
    skills_approve.add_argument("file", help="Path to the SKILL.md")
    skills_approve.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    # ── extensions ────────────────────────────────────────────────────────
    ext_parser = subparsers.add_parser(
        "extensions",
        help="Ledger of everything that puts instructions or code into an agent: skills, plugins, hooks, MCP servers, repo files that run commands",
    )
    ext_subs = ext_parser.add_subparsers(dest="extensions_subcommand")
    _ext_list = ext_subs.add_parser("list", help="What is installed, where it came from, what it can do (exit 1 if new/changed)")
    _ext_list.add_argument("--kind", choices=["skill", "plugin", "hook", "mcp", "command"], default=None)
    _ext_why = ext_subs.add_parser("why", help="One extension's chain: origin, installer, sessions that used it, documents it caused to be fetched")
    _ext_approve = ext_subs.add_parser("approve", help="Accept a NEW/CHANGED extension after review")
    for _p in (_ext_why, _ext_approve):
        _p.add_argument("ref", help="Extension id, path or name")
    _ext_wrap = ext_subs.add_parser("wrap-hooks", help="Route third-party hook commands through Prismor so each run is recorded")
    _ext_unwrap = ext_subs.add_parser("unwrap-hooks", help="Restore the original third-party hook commands")
    _ext_report = ext_subs.add_parser("report", help="Send this machine's ledger to the Prismor console (automatic when something is installed or changes)")
    for _p in (_ext_list, _ext_why, _ext_approve, _ext_wrap, _ext_unwrap, _ext_report):
        _p.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")
        _p.add_argument("--json", action="store_true", help="Machine-readable output")

    _exec_hook = subparsers.add_parser("exec-hook", help=argparse.SUPPRESS)
    _exec_hook.add_argument("--id", default="")
    _exec_hook.add_argument("hook_command", nargs=argparse.REMAINDER)

    # ── memory ────────────────────────────────────────────────────────────
    memory_parser = subparsers.add_parser(
        "memory",
        help="Instruction-file integrity: TOFU baselines, content scanning, signed mode",
    )
    memory_subs = memory_parser.add_subparsers(dest="memory_subcommand")

    memory_status = memory_subs.add_parser("status", help="Show trust table for workspace instruction files")
    memory_status.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    memory_trust = memory_subs.add_parser("trust", help="Record a TOFU baseline for FILE")
    memory_trust.add_argument("file", help="Path to the instruction file")
    memory_trust.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    memory_verify = memory_subs.add_parser("verify", help="Check FILE integrity against trust store (read-only)")
    memory_verify.add_argument("file", help="Path to the instruction file")
    memory_verify.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    memory_scan = memory_subs.add_parser("scan", help="Content-scan FILE(s) for memory-poisoning directives")
    memory_scan.add_argument("file", nargs="+", help="Path(s) to instruction file(s)")

    memory_approve = memory_subs.add_parser("approve", help="Re-baseline FILE after a reviewed change")
    memory_approve.add_argument("file", help="Path to the instruction file")
    memory_approve.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    memory_sign = memory_subs.add_parser("sign", help="Ed25519-sign FILE (requires PRISMOR_MEMORY_SIGNED_MODE=1)")
    memory_sign.add_argument("file", help="Path to the instruction file")
    memory_sign.add_argument("--key", required=True, help="Path to Ed25519 private key")
    memory_sign.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    memory_unsign = memory_subs.add_parser("unsign", help="Remove Ed25519 signature from FILE")
    memory_unsign.add_argument("file", help="Path to the instruction file")
    memory_unsign.add_argument("--workspace", default=None, help="Workspace path (default: cwd)")

    return parser


def _effective_verdict(finding: Dict[str, Any]) -> str:
    """What this finding would actually do, as `check` should report it.

    A rule's `action` is what it asks for; the finding's resolved `mode` is what
    it gets. Those used to be the same thing in practice, so reporting `action`
    was fine. They are not the same once a policy names its blocking set
    explicitly (`prismor setup --mode enforce`): an unselected rule still
    carries `action: block` while resolving to observe, and reporting BLOCK for
    something that will only warn makes `prismor check` useless for the exact
    question it exists to answer.
    """
    action = str(finding.get("action") or "warn").lower()
    from prismor.runtime.contract import VERDICTS, verdict_of
    # hooks.should_block never blocks on a match inside inert text (a grep
    # pattern, a commit message), whatever the mode.
    if str(finding.get("mode") or "").lower() == "enforce" and not finding.get("contextInert"):
        # Same verdict the hook reaches (hooks.should_block → contract.verdict_of):
        # an enforce-mode finding stops the call whatever its declared action,
        # so `warn` there used to print WARN for what the hook blocked.
        return verdict_of(finding).upper()
    if action in VERDICTS:  # block, step_up, defer, modify: the hook does none of them here
        return "WARN"
    return action.upper()


def _align_check_with_hook(engine, findings: List[Dict[str, Any]], workspace: Path, kind: str) -> None:
    """Mark findings with the verdict the installed hook would reach.

    Hooks installed with ``--mode enforce`` on a legacy policy block by category
    (runtime.evaluate_tool_call → legacy_should_block) while the finding still
    carries the rule's observe mode, so `check` said WARN for what the hook
    blocked (`git push --force` on dev-safe).
    """
    if not findings or not getattr(engine, "is_legacy_policy", False):
        return
    try:
        from prismor.runtime.hooks import hook_health, legacy_should_block, should_block
        if not any(c.get("configured") and c.get("mode") == "enforce" for c in hook_health(workspace)):
            return
        etype = {"read": "file_read", "write": "file_write", "text": "text"}.get(kind, "shell")
        event = {"type": etype, "agent_event": "PreToolUse"}
        if should_block(findings, event) is not None:
            return
        hit = legacy_should_block(findings, event, engine.block_categories)
    except Exception:
        return
    if hit is not None:
        hit["mode"] = "enforce"


def _pause_note() -> str:
    """`check` reports policy, but a paused machine does not enforce it."""
    try:
        from prismor.runtime import pause as _pause
        if _pause.active_state() is not None:
            return _color("Paused:", _YELLOW) + " policy enforcement is suspended until `prismor resume` " \
                f"(findings are still recorded). " + (_pause.hard_note(_pause.active_state()) if _pause.lifts_floor(_pause.active_state())
                                                       else _pause.FLOOR_NOTE)
    except Exception:
        pass
    return ""


def _blocks(finding: Dict[str, Any]) -> bool:
    return _effective_verdict(finding) == "BLOCK"


# Which agent's shell `prismor check` runs in, from the marker it sets.
_AGENT_BY_ENV = (("CLAUDECODE", "claude"), ("CODEX_THREAD_ID", "codex"), ("CODEX_SANDBOX", "codex"),
                 ("CURSOR_AGENT", "cursor"), ("GEMINI_CLI", "gemini"))
# The session id those agents export to their shells (Codex's thread is its session).
_SESSION_BY_ENV = ("CLAUDE_CODE_SESSION_ID", "CODEX_THREAD_ID")


def _report_agent_precheck(engine: "PolicyEngine", findings: List[Dict[str, Any]],
                           workspace: Path, check_type: str, value: str) -> None:
    """Tell the org about an agent that asked `prismor check` and got BLOCK.

    The workspace instructions have agents pre-check risky commands; one that
    gets BLOCK stops there, so the hook never sees the command and the org
    never sees the attempt. Report it through the normal telemetry path, as an
    observed "would block" (nothing ran), redacted like any other record.
    Agent shells only: a human or CI running check is not an attempt.
    Best-effort; never changes the exit code."""
    from prismor.runtime.agent_env import running_under_agent
    if not running_under_agent() or not getattr(engine, "outputs", None):
        return
    try:
        from prismor.runtime.principal import resolve_subject
        from prismor.runtime.runtime import _dispatch_telemetry
        etype, field = {"read": ("file_read", "path"), "write": ("file_write", "path"),
                        "text": ("text", "text")}.get(check_type, ("shell", "command"))
        agent = next((a for k, a in _AGENT_BY_ENV if os.environ.get(k)), "unknown")
        blocking = [{**f, "mode": "observe", "precheck": True,
                     "title": f"Agent pre-check would block: {f.get('title') or f.get('ruleId')}"}
                    for f in findings if _blocks(f)]
        _dispatch_telemetry(
            engine=engine, findings=blocking,
            event={"type": etype, field: value, "agent_event": "PreCheck",
                   "metadata": {"tool_name": "prismor check"}},
            # The device's mode: BLOCK means the policy enforces this rule.
            # The record's verdict stays "observed" via the findings above.
            # The agent's own session, so the console files the record under
            # it; without one it reached the org but no session showed it.
            workspace=workspace, agent=agent, mode="enforce",
            session_id=next((os.environ[k] for k in _SESSION_BY_ENV if os.environ.get(k)), None),
            subject=resolve_subject(),
        )
    except Exception:
        pass


def _print_findings(
    findings: List[Dict[str, Any]],
    *,
    engine: Optional["PolicyEngine"] = None,
    explain: bool = False,
    suggest: bool = False,
    input_value: Optional[str] = None,
) -> None:
    """Shared finding renderer used by ``check`` and ``check --from-log``."""
    for f in findings:
        sev = f["severity"]
        color = _RED if sev == "CRITICAL" else _YELLOW if sev == "HIGH" else _DIM
        suppressed = f.get("suppressedBy")
        if suppressed:
            # It matched; an exception swallowed it. Saying so is the whole
            # point — a silently dropped finding looks like a rule that never
            # fired, and that is how a too-broad allowlist survives review.
            color = _DIM
            action_label = "SUPPRESSED"
        else:
            action_label = _effective_verdict(f)
        print(_color(f"[{sev}]", color) + f" {f['title']}  " + _color(f"({action_label})", color))
        if suppressed:
            reason = str(suppressed.get("reason") or "no reason given")
            print(_color(f"  suppressed by allowlist {suppressed.get('id')!r} — {reason}", _DIM))
        evidence = str(f.get("evidence", "")).split("\n", 1)[0]
        print(f"  rule: {f.get('ruleId', '?')}  evidence: {safe_text(evidence)}")

        if explain and engine is not None:
            rule = next((r for r in engine.rules if r.id == f.get("ruleId")), None)
            if rule is not None:
                print(f"  category: {f.get('category')}  action: {f.get('action')}")
                # The two questions --explain exists to answer: who set this
                # rule, and why does `action: block` sometimes only warn?
                print(f"  defined by: {rule.layer} policy layer")
                try:
                    mode, why = engine.explain_mode(rule)
                    verdict = "blocks" if mode == "enforce" else "reports only"
                    print(f"  mode: {mode} — {why}  →  {verdict}")
                except Exception:
                    pass
                if f.get("contextInert"):
                    print("  context: matched inside inert text "
                          "(commit message, PR body, grep pattern) — reports, never blocks")
                print(f"  event_types: {sorted(rule.event_types)}")
                print(f"  fields: {rule.fields}")
                print(f"  pattern: {_truncate_str(rule.patterns.pattern, 160)}")
                if rule.condition is not None:
                    print(f"  condition: {rule.condition.source}")
                if rule.when is not None:
                    print(f"  when: {rule.when.source}")
            else:
                print(f"  (built-in rule — no YAML pattern)")

        if suggest:
            value = input_value if input_value is not None else evidence
            rid = f.get("ruleId", "?")
            print()
            print(_color("  # Paste into .prismor/policy.yaml to suppress this finding:", _DIM))
            print("  allowlists:")
            print(f"    - id: allow-{rid}-{abs(hash(value)) % 10000:04d}")
            print(f"      rule_ids: [{rid}]")
            print("      match: exact")
            print(f"      reason: \"intentional — reviewed on {datetime.now().date().isoformat()}\"")
            print(f"      patterns: [{json.dumps(re.escape(value))}]")


def _truncate_str(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def codex_trust_line(workspace: Path) -> Optional[str]:
    """One line on whether Codex will run the installed hooks, or None if it will."""
    from prismor.runtime.hooks import codex_hook_trust
    trust = codex_hook_trust(workspace)
    if trust["status"] != "untrusted":
        return None
    return ("Codex has not trusted these hooks yet, so it will NOT run them: this workspace is "
            "unscreened for Codex until you open `codex` here once and accept the hook-trust "
            "prompt (headless runs: `codex exec --dangerously-bypass-hook-trust`).")


def _copilot_trusted_folders() -> Optional[List[str]]:
    """``trusted_folders`` from Copilot's ~/.copilot/config.json, or None if unreadable."""
    try:
        raw = (Path.home() / ".copilot" / "config.json").read_text(encoding="utf-8-sig")
        # The file may open with // comment lines.
        data = json.loads("\n".join(l for l in raw.splitlines() if not l.lstrip().startswith("//")))
        folders = data.get("trusted_folders", data.get("trustedFolders"))
        return [str(f) for f in folders] if isinstance(folders, list) else None
    except Exception:
        return None


def copilot_trust_line(workspace: Path) -> Optional[str]:
    """A warning when Copilot may skip this workspace's repository hooks, else None.

    Copilot ignores .github/hooks in a folder it has not trusted ("Skipped
    repository hooks ... because the folder is not trusted"), so `status` can
    say enforce while nothing runs. Global hooks (~/.copilot/hooks) are not
    affected, so a global install needs no warning.
    """
    from prismor.runtime.hooks import hook_installed
    try:
        if not hook_installed("copilot", "project", workspace):
            return None
        if hook_installed("copilot", "system", workspace):
            return None  # a policy hook runs whatever the folder trust
    except Exception:
        return None
    folders = _copilot_trusted_folders()
    if folders is not None:
        here = os.path.normcase(os.path.abspath(workspace))
        for f in folders:
            base = os.path.normcase(os.path.abspath(os.path.expanduser(f)))
            if here == base or here.startswith(base.rstrip("\\/") + os.sep):
                return None
        why = "this folder is not in Copilot's trusted_folders"
    else:
        why = "Prismor cannot tell whether Copilot trusts this folder"
    return (f"Copilot skips repository hooks (.github/hooks) in a folder it has not trusted, so it may "
            f"NOT run them: {why}. Trust the folder when Copilot asks (or add it to trusted_folders in "
            "~/.copilot/config.json), or install globally: prismor install-hooks --agent copilot --scope global.")


def _print_status_quota(engine: Any) -> None:
    """The `Prismor API:` line in `prismor status`: what is left of this month.

    Only for workspaces that actually use the hosted judge — everyone else should
    not pay a network call for a line that does not apply to them. Never raises:
    status must render offline.
    """
    try:
        cfg = (getattr(engine, "semantic_guard_config", None) or {}) if engine is not None else {}
        if str(cfg.get("provider") or "").lower() != "prismor":
            return
        from prismor.runtime.enterprise import cli_login as _cli_login

        quota = _cli_login.quota()
        if quota is None:
            print(f"  {_color('Prismor API:', _GREEN)} judge configured; usage unavailable "
                  f"(offline, or this machine is not signed in — `prismor login`)")
            return
        limit = quota.get("limit")
        if limit is None:
            left = f"{quota.get('used', 0):,} used this month (unlimited)"
        else:
            left = (f"{quota.get('remaining', 0):,} of {limit:,} verdicts left this month"
                    f" ({quota.get('used', 0):,} used)")
        resets = str(quota.get("resets") or "")[:10]
        print(f"  {_color('Prismor API:', _GREEN)} {left}{f', resets {resets}' if resets else ''}")
    except Exception:
        pass


def _print_codex_trust_note(agents: List[str], workspace: Optional[Path] = None) -> None:
    """Codex silently ignores hooks it has not been told to trust — the hook file
    is written, `status` says installed, and nothing ever fires. Check, and say so
    only when it is actually the case."""
    if "codex" not in agents:
        return
    line = codex_trust_line(workspace) if workspace is not None else None
    if line:
        print(f"  {line}")
    elif workspace is not None:
        print("  Codex has trusted these hooks; they will run.")
    else:
        print("  Codex runs hooks only after you trust them: open the Codex TUI once in this "
              "workspace and accept the hook-trust prompt, or for headless runs pass "
              "`codex exec --dangerously-bypass-hook-trust`.")


def _warn_other_scope_hooks(workspace: Path, scope: str, agents: List[str], *, installed: bool) -> None:
    """After (un)installing at one scope, point out hooks for the same agents at
    the OTHER scope: both dispatch, so an install doubles screening and an
    uninstall leaves screening on."""
    from prismor.runtime.hooks import hook_installed as _hook_installed
    from prismor.runtime.hooks import shares_global_config as _shares_global_config
    other = "project" if scope != "project" else "global"
    # In ~ both scopes are one file: "remove one" would remove the only hook.
    still = [a for a in agents if _hook_installed(a, other, workspace)
             and (scope == "system" or not _shares_global_config(a, workspace))]
    if not still:
        return
    if installed:
        state, why = "also", "Each tool call is now screened twice. To remove one:"
    else:
        state, why = "still", "Prismor keeps screening this workspace. To stop:"
    print(f"\n  {_color('!', _YELLOW)} {_color(', '.join(still), _BOLD)} {state} hooked at {other} scope")
    print(f"    {why}")
    print(f"    {_color(f'prismor uninstall-hooks --agent {still[0]} --scope {other}', _CYAN)}\n")


def _note_scope_precedence(workspace: Path, scope: str, agents: List[str]) -> None:
    """After an install, say what happens where the same agent is hooked at both
    project and global scope. A pinned project hook takes precedence: the global
    one steps aside in this workspace (hook_dispatch._global_hook_yields). Where
    that cannot apply (enrolled device, portable project hook), both still run."""
    from prismor.runtime.hooks import hook_mode
    scope = "global" if scope == "user" else scope
    if scope not in ("project", "global"):
        _warn_other_scope_hooks(workspace, scope, agents, installed=True)
        return
    try:
        from prismor.runtime.enterprise import identity as _identity
        enrolled = _identity.is_enrolled()
    except Exception:
        enrolled = True
    both = [a for a in agents if hook_mode(a, "project", workspace) and hook_mode(a, "global", workspace)]
    if not both:
        return
    from prismor.runtime.hooks import _config_path
    pinned = [a for a in both if "--workspace" in _config_path(a, "project", workspace).read_text(encoding="utf-8")]
    if enrolled or not pinned:
        _warn_other_scope_hooks(workspace, scope, both, installed=True)
        return
    for agent in pinned:
        print(f"\n  {_color(agent, _BOLD)} is hooked at both project and global scope. "
              f"In this workspace the project hook takes precedence ({hook_mode(agent, 'project', workspace)} mode);")
        print("    the global hook steps aside, so each call is screened once.\n")
    if len(pinned) < len(both):
        _warn_other_scope_hooks(workspace, scope, [a for a in both if a not in pinned], installed=True)


def _warn_enrolled_self_heal(workspace: Path, scope: str, agents: List[str]) -> None:
    """Warn when uninstalling hooks on an enrolled device that org self-healing
    (ensure_global_coverage) will re-install removed global hooks on the next
    remote policy refresh unless the device is un-enrolled first."""
    try:
        from prismor.runtime.enterprise import identity as _identity
        if not _identity.is_enrolled():
            return
    except Exception:
        return
    if scope == "project":
        from prismor.runtime.hooks import hook_installed as _hook_installed
        # If every targeted agent still has a global hook, ensure_global_coverage
        # won't re-install anything (and _warn_other_scope_hooks already tells
        # the user global hooks are still active).
        if agents and all(_hook_installed(a, "global", workspace) for a in agents):
            return
    print(f"\n  {_color('!', _YELLOW)} {_color('Device is enrolled in an organization', _BOLD)}")
    print(
        "    Org enrollment self-healing (ensure_global_coverage) will re-install removed "
        "global hooks on the next policy refresh triggered by another hooked agent or running session."
    )
    print(f"    To keep hooks removed, un-enroll first:  {_color('prismor logout', _CYAN)}\n")


def _hooked_twice(project: Iterable[str], global_: Iterable[str], workspace: Path) -> List[str]:
    """Agents whose calls two hooks screen here. In ~ both scopes can be one file,
    hooked once, and a recorded project hook makes the global one step aside."""
    from prismor.runtime.hooks import shares_global_config
    return sorted(a for a in set(project) & set(global_) if not shares_global_config(a, workspace)
                  and not _global_hook_yields(a, {"cwd": str(workspace)}, None))


def _hooks_by_scope(workspace: Path, checks: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Dict[str, Optional[str]]]:
    """{scope: {agent: mode}} for every agent hooked at project or global scope."""
    from prismor.runtime.hooks import hook_health
    out: Dict[str, Dict[str, Optional[str]]] = {"project": {}, "global": {}}
    for check in checks if checks is not None else hook_health(workspace):
        if check["configured"]:
            out[check["scope"]][check["agent"]] = check["mode"]
    return out


def _list_agent_ids_for_check(workspace: Path) -> List[str]:
    """IAM profile names defined for this workspace (project + global iam.yaml)."""
    from prismor.runtime.iam import list_agent_ids, load_iam_config
    try:
        return list_agent_ids(load_iam_config(workspace))
    except Exception:
        return []


def _dashboard_sparkline(day_counts: List[int]) -> str:
    """Return a 1-line bar sparkline for a list of per-day counts (oldest→newest)."""
    _BARS = " ▁▂▃▄▅▆▇█"
    if not day_counts or max(day_counts) == 0:
        return "─" * len(day_counts)
    peak = max(day_counts)
    return "".join(_BARS[min(int(c / peak * 8 + 0.5), 8)] for c in day_counts)


def _spark_under(spark: str, labels: List[str]) -> str:
    """Centre each bar under its day label ("Fri 9" and "Thu 15" differ in
    width, so a fixed two-space gap drifted off the labels)."""
    return "  ".join(bar.center(len(label)) for bar, label in zip(spark, labels))


def _day_bucket(ts: str, now: datetime, days: int) -> Optional[int]:
    """Index (0 = oldest) of the calendar day ``ts`` falls on in the last
    ``days`` days, matching the day labels; None outside the window."""
    try:
        dt = datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith("Z") else ts)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    bucket = days - 1 - (now.date() - dt.astimezone(now.tzinfo).date()).days
    return bucket if 0 <= bucket < days else None


def _sessions_in_window(
    workspace: Path, days: int
) -> List[Dict[str, Any]]:
    """Return sessions whose updatedAt/startedAt falls within the last `days` days."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    all_sessions = list_sessions(workspace, 500)
    result = []
    for s in all_sessions:
        ts = s.get("updatedAt") or s.get("startedAt") or ""
        if not ts:
            continue
        try:
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt >= cutoff:
                result.append(s)
        except Exception:
            pass
    return result


def _print_dashboard(days: int = 7) -> None:
    """Global overview across all registered workspaces filtered to the last N days."""
    home = str(Path.home())
    workspaces = list_registered_workspaces()
    now = datetime.now(timezone.utc)

    # ── Header ────────────────────────────────────────────────────────────
    print()
    print(f"  {_color('PRISMOR', _BOLD)}  all workspaces")
    print(f"  {'─' * 50}")
    print()

    # ── Period filter bar ─────────────────────────────────────────────────
    period_label = f"last {days} day{'s' if days != 1 else ''}"
    day_labels = [f"{day:%a} {day.day}" for day in
                  (now - timedelta(days=days - 1 - i) for i in range(days))]
    print(f"  {_color('Period:', _CYAN)}  {period_label}  {_color('(--days N to change)', _DIM)}")
    print(f"  {_color('  '.join(day_labels), _DIM)}")

    # Global per-day findings count (all workspaces combined) for sparkline
    global_day_counts: List[int] = [0] * days
    for ws in workspaces:
        for s in _sessions_in_window(ws, days):
            bucket = _day_bucket(s.get("updatedAt") or s.get("startedAt") or "", now, days)
            if bucket is not None:
                global_day_counts[bucket] += s.get("findingsCount", 0)

    spark = _dashboard_sparkline(global_day_counts)
    print(f"  {_color(_spark_under(spark, day_labels), _YELLOW)}")
    print()

    if not workspaces:
        print(f"  {_color('No registered workspaces found.', _DIM)}")
        print(f"  Run {_color('prismor setup', _CYAN)} in a project to register it.")
        print()
        return

    # ── Per-workspace tiles ───────────────────────────────────────────────
    for ws in workspaces:
        ws_display = str(ws).replace(home, "~")
        sessions = _sessions_in_window(ws, days)
        all_sessions = list_sessions(ws, 1)

        with_findings = sum(1 for s in sessions if s.get("findingsCount", 0) > 0)

        # Latest session risk (always from the most recent session, not filtered)
        latest_risk = 0
        latest_time = ""
        if all_sessions:
            latest = all_sessions[0]
            latest_risk = latest.get("riskScore", 0)
            ts = latest.get("updatedAt") or latest.get("startedAt") or ""
            if ts:
                latest_time = _relative_time(ts)

        risk_color = _RED if latest_risk >= 50 else _YELLOW if latest_risk >= 20 else _GREEN

        mode = ""
        from prismor.runtime.hooks import hook_health
        _checks = hook_health(ws)
        _hs = _hooks_by_scope(ws, checks=_checks)
        _modes = list(_hs["project"].values()) + list(_hs["global"].values())
        if "enforce" in _modes:
            mode = "enforce"
        elif "observe" in _modes:
            mode = "observe"
        elif _modes:
            mode = "hooked"

        # Per-workspace sparkline for the days window
        ws_day_counts: List[int] = [0] * days
        for s in sessions:
            bucket = _day_bucket(s.get("updatedAt") or s.get("startedAt") or "", now, days)
            if bucket is not None:
                ws_day_counts[bucket] += s.get("findingsCount", 0)
        ws_spark = _dashboard_sparkline(ws_day_counts)

        risk_str = _color(f"risk={latest_risk}/100", risk_color)
        findings_str = f"{with_findings} session{'s' if with_findings != 1 else ''} with findings" if with_findings > 0 else _color("clean", _GREEN)
        mode_str = _color(mode + " (configured)", _GREEN if mode == "enforce" else _YELLOW) if mode else _color("no hooks", _DIM)
        time_str = _color(latest_time or "—", _DIM)

        print(f"  {_color(ws_display, _BOLD)}")
        print(f"    {risk_str}  {findings_str}  {mode_str}  {time_str}")
        for check in _checks:
            if check["state"] != "ok":
                print(f"    hook health: {check['agent']} ({check['scope']}): {check['detail']}")
        print(f"  {_color(_spark_under(ws_spark, day_labels), _YELLOW)}")
        print()

    # ── Footer ────────────────────────────────────────────────────────────
    total_ws = len(workspaces)
    total_findings_window = sum(
        sum(1 for s in _sessions_in_window(ws, days) if s.get("findingsCount", 0) > 0)
        for ws in workspaces
    )
    print(f"  {'─' * 50}")
    print(f"  {total_ws} workspace{'s' if total_ws != 1 else ''}  |  {total_findings_window} session{'s' if total_findings_window != 1 else ''} with findings  ({period_label})")
    print()


def _relative_time(ts: str) -> str:
    """Convert ISO timestamp to relative time string."""
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        diff = now - dt
        secs = int(diff.total_seconds())
        if secs < 60:
            return "just now"
        if secs < 3600:
            m = secs // 60
            return f"{m}m ago"
        if secs < 86400:
            h = secs // 3600
            return f"{h}h ago"
        d = secs // 86400
        return f"{d}d ago"
    except Exception:
        return ts[:10] if len(ts) >= 10 else ts


# ── New command implementations ─────────────────────────────────────────


def _run_query(args) -> None:
    from prismor.runtime.query import QueryError, format_rows, resolve_db_path, run_query, schema

    ws = Path(args.workspace).expanduser().resolve() if getattr(args, "workspace", None) else None
    db_path = resolve_db_path(ws)
    if getattr(args, "path", False):
        print(db_path)
        return
    try:
        if getattr(args, "schema", False):
            for table, cols in schema(db_path).items():
                print(f"{table}: {', '.join(cols)}")
            return
        if not args.sql:
            print("usage: prismor query \"SELECT ...\"   |   prismor query --schema", file=sys.stderr)
            print("docs:  prismor docs query-your-data", file=sys.stderr)
            sys.exit(2)
        rows = run_query(args.sql, db_path, limit=args.limit, workspace=ws)
    except QueryError as exc:
        print(f"prismor query: {exc}", file=sys.stderr)
        sys.exit(1)
    print(format_rows(rows, args.format))


def _run_docs(args) -> None:
    from prismor.runtime.server import _docs_dir, _docs_list

    root = _docs_dir()
    if root is None:
        print("docs are not bundled with this install — see https://prismor.dev/docs", file=sys.stderr)
        sys.exit(1)
    name = getattr(args, "name", None)
    if not name:
        for d in _docs_list(root):
            print(f"{d['name'][:-3]:<36} {d['title']}")
        return
    name = name if name.endswith(".md") else f"{name}.md"
    if "/" in name or "\\" in name or not (root / name).is_file():
        print(f"no doc named {name!r} — `prismor docs` lists them", file=sys.stderr)
        sys.exit(1)
    print((root / name).read_text(encoding="utf-8"))


def _quote_path(p: Any) -> str:
    """A path as typed into the user's shell: double quotes on Windows, POSIX quoting elsewhere."""
    t = str(p)
    if os.name == "nt":
        return f'"{t}"' if re.search(r"[\s&()^%!]", t) else t
    import shlex
    return shlex.quote(t)


def _nonneg_int(v: str) -> int:
    n = int(v)
    if n < 0:
        raise argparse.ArgumentTypeError("must be 0 or greater")
    return n


def _run_trail(args) -> None:
    """`prismor trail` — the signed, hash-chained audit trail of agent actions.

    `verify` re-walks trail.jsonl (hashes, linkage, seq, signatures) and exits
    non-zero on anything but a clean chain; `show` renders recent records;
    `checkpoint` emits a signed chain head for anchoring outside this machine.
    """
    from prismor.runtime.enterprise import audit_trail as _audit

    sub = getattr(args, "trail_command", None)

    if sub == "export":
        from prismor.runtime.enterprise import evidence_pack as _pack
        if args.verify:
            rep = _pack.verify_pack(Path(args.verify), pubkey_b64=args.pubkey)
            if args.json:
                print(json.dumps(rep, indent=2))
            elif rep.get("unreadable"):
                print(f"✗ evidence pack {args.verify}: not a readable pack")
            else:
                print(f"{'✓' if rep['ok'] else '✗'} evidence pack {args.verify}: "
                      f"{rep.get('decisions')} decisions, {rep.get('records')} records"
                      f"{'' if rep.get('signed') else ' (unsigned)'}")
                for err in rep["errors"]:
                    print(f"  ✗ {err}")
            raise SystemExit(0 if rep["ok"] else 1)
        man = _pack.export(Path(args.out), session=args.session, since=args.since, until=args.until)
        if args.json:
            print(json.dumps(man, indent=2))
        else:
            print(f"✓ wrote {man['decisions']} decisions to {args.out}/ "
                  f"({'signed' if man.get('signature') else 'unsigned: pip install prismor[signing]'})")
            if man["missing_authority"]:
                print(f"  ⚠ {len(man['missing_authority'])} authority snapshot(s) not found on this device")
            print(f"  verify: prismor trail export --verify {_quote_path(args.out)}")
        return

    if sub == "verify":
        report = _audit.verify_trail(pubkey_b64=getattr(args, "pubkey", None))
        if getattr(args, "json", False):
            print(json.dumps(report, indent=2))
            raise SystemExit(0 if report["ok"] else 1)
        glyph = {"ok": "✓", "empty": "✓", "gaps": "⚠", "tampered": "✗"}.get(report["status"], "?")
        print(
            f"{glyph} audit trail {report['status']} — {report['records']} records "
            f"({report['signed']} signed, {report['unsigned']} unsigned)"
        )
        if report.get("pinned_key_id"):
            print(f"  verified against key id {report['pinned_key_id']}")
        if report.get("unverifiable"):
            print(f"  ⚠ {report['unverifiable']} signed record(s) not checked: the signature "
                  "backend is not installed. Hash chain and order were still verified. "
                  "To check signatures too: pip install 'prismor[signing]'")
        if report["unsigned"] and not report["signed"]:
            # The default install: no `cryptography`, so nothing is signed.
            print("  · no record is signed: install 'prismor[signing]' to sign new records. The hash "
                  "chain catches edits and gaps, but anyone who can write the file can rebuild an unsigned chain.")
        elif report["unsigned"]:
            print(f"  · {report['unsigned']} record(s) are unsigned (written before a device "
                  "signing key existed, or while signing was unavailable). The hash chain still covers them.")
        # A long tail of identical lines buries the summary; show a few, count the rest.
        _cap = 10
        for i, (lo, hi) in enumerate(report["gaps"]):
            if i == _cap:
                print(f"  … and {len(report['gaps']) - _cap} more gap(s) (--json for all)")
                break
            span = f"record {lo}" if lo == hi else f"records {lo}–{hi}"
            print(f"  ⚠ gap: {span} missing — crash and deletion look identical locally; "
                  f"compare against a saved checkpoint (prismor trail checkpoint) to tell them apart")
        _lost = report["unrecorded"]
        for note in _lost[:_cap]:
            _when = datetime.fromtimestamp(note["t"]).strftime("%Y-%m-%d %H:%M:%S") if isinstance(
                note.get("t"), (int, float)) else "unknown time"
            print(f"  ⚠ no record: {note.get('tool_name') or 'a call'} started {_when} by "
                  f"{note.get('agent') or 'an agent'}, session {note.get('session_id') or '-'}")
        if len(_lost) > _cap:
            print(f"  … and {len(_lost) - _cap} more call(s) with no record (--json for all)")
        if _lost:
            print("  These calls were started, and their verdict was never written. The hook may have been "
                  "stopped, run out of time, or failed to write. Set PRISMOR_AUDIT_STRICT=1 to refuse a call "
                  "whose record cannot be written.")
        if report["starts_missing"]:
            print(f"  ⚠ {report['starts_missing']} record(s) have no start note: "
                  "started.jsonl was cut or replaced, so calls with no record may be missing from this list")
        for err in report["errors"]:
            where = f"seq {err['seq']}" if err.get("seq") is not None else f"line {err.get('line')}"
            if err.get("seq") is None and err.get("line") is None:
                print(f"  ✗ {err['kind']}: {err['detail']}")
                continue
            print(f"  ✗ {err['kind']} at {where}: {err['detail']}")
        _fails = report["sig_failures"]
        for seq in _fails[:_cap]:
            print(f"  ✗ invalid signature at seq {seq}")
        if len(_fails) > _cap:
            print(f"  … and {len(_fails) - _cap} more invalid signature(s) (--json for all)")
        for fk, count in (report.get("foreign_keys") or {}).items():
            span = (report.get("foreign_spans") or {}).get(fk)
            where = (f" (seq {span[0]}–{span[1]}, {str(span[2])[:10]} to {str(span[3])[:10]})"
                     if span else "")
            print(f"  ✗ {count} record(s) signed by foreign key {fk}{where} — "
                  f"history may have been rewritten and re-signed")
        raise SystemExit(0 if report["ok"] else 1)

    if sub == "show":
        path = _audit.trail_path()
        if not path.exists():
            print("No audit trail yet — records appear as agents make tool calls.")
            return
        last = max(1, int(getattr(args, "last", 20) or 20))
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines[-last:]:
            try:
                r = json.loads(line)
            except ValueError:
                print("  <unparseable line>")
                continue
            verdict = str(r.get("verdict") or r.get("status") or r.get("record_type") or "?")
            glyph = {"allowed": "·", "warned": "⚠", "blocked": "✗",
                     "step_up": "?", "approved": "✓", "denied": "✗"}.get(verdict, "·")
            ts = str(r.get("ts") or "")[:19]
            who = str(r.get("agent_name") or r.get("agent") or r.get("changed_by") or "-")
            tool = str(r.get("tool_name") or r.get("event_type") or r.get("event") or "-")
            detail = str(r.get("input_summary") or r.get("reason") or "").replace("\n", " ")
            print(f"  [{str(r.get('seq', '?')):>5}] {ts} {glyph} {verdict:<9} "
                  f"{who:<12} {tool:<20} {detail[:70]}")
        return

    if sub == "checkpoint":
        cp = _audit.checkpoint()
        text = json.dumps(cp, indent=2)
        out = getattr(args, "out", None)
        if out:
            Path(out).write_text(text + "\n", encoding="utf-8")
            print(f"Checkpoint at seq {cp['seq']} written to {out}")
        else:
            print(text)
        if not cp.get("signature"):
            sys.stderr.write(
                "[prismor] warning: checkpoint is unsigned — install `prismor[signing]` "
                "for Ed25519 signatures\n"
            )
        return

    print("Usage: prismor trail {verify|show|checkpoint}")
    raise SystemExit(2)


def _run_discover(args, workspace: Path, repo_root: Path) -> None:
    """`prismor discover` — sweep this host for AI agents, MCP servers and
    provider keys running outside Prismor's coverage (shadow AI)."""
    from prismor.runtime import discover_cli

    section = getattr(args, "section", "all") or "all"
    if section not in {"all", "agents", "mcp", "keys", "live"}:
        from prismor.runtime import inventory_cli
        raise SystemExit(inventory_cli.execute(args, workspace))

    as_json = getattr(args, "json", False)
    scan_files = not getattr(args, "no_file_scan", False)

    fix = getattr(args, "fix", False)
    fix_kw = {
        "fix": fix,
        "assume_yes": getattr(args, "yes", False),
        "repo_root": repo_root,
        "mode": getattr(args, "fix_mode", "observe"),
    }

    if section == "live":
        discover_cli.discover_live(workspace, as_json=as_json)
    elif section == "agents":
        discover_cli.discover_agents(workspace, as_json=as_json, **fix_kw)
    elif section == "mcp":
        discover_cli.discover_mcp(workspace, as_json=as_json,
                                  stop=getattr(args, "stop", False),
                                  prune=getattr(args, "prune", False), **fix_kw)
    elif section == "keys":
        discover_cli.discover_keys(workspace, as_json=as_json,
                                   scan_files=scan_files, **fix_kw)
    else:
        discover_cli.discover_all(
            workspace, as_json=as_json, scan_files=scan_files,
            fail_on_shadow=getattr(args, "fail_on_shadow", False),
            report_to_console=getattr(args, "report", False),
            quiet=getattr(args, "quiet", False), **fix_kw)


def _run_attest(args, workspace: Path, repo_root: Path) -> None:
    """`prismor attest` — a signed evidence bundle (posture + inventory + trail
    anchor) an auditor can re-verify offline with `attest verify`."""
    from prismor.runtime.enterprise import attestation as _attest

    sub = getattr(args, "attest_command", None)

    if sub == "coverage":
        from prismor.runtime.enterprise import compliance as _compliance
        cov = _compliance.coverage(workspace)
        if getattr(args, "json", False):
            print(json.dumps(cov, indent=2))
            return
        s = cov["summary"]
        print(f"\n  {_color('PRISMOR', _BOLD)}  framework coverage  "
              f"({s['controls_covered']}/{s['controls_total']} controls across "
              f"{s['frameworks']} frameworks)\n")
        for fw in cov["frameworks"]:
            print(f"  {_color(fw['title'], _BOLD)}  {fw['covered']}/{fw['total']}")
            for c in fw["controls"]:
                mark = "✓" if c["covered"] else "·"
                by = f"  ({', '.join(c['by'])})" if c["covered"] else ""
                print(f"    {mark} {c['id']:<14} {str(c['title'])[:48]}{by}")
            print()
        print("  Coverage = a rule mapping this control is active. Evidence of what")
        print("  Prismor enforces, not a legal compliance opinion.\n")
        return

    if sub == "verify":
        try:
            from prismor.runtime.winutil import read_text_file
            bundle = json.loads(read_text_file(args.bundle))
        except (OSError, ValueError) as exc:
            print(f"✗ cannot read bundle: {exc}")
            raise SystemExit(2)
        report = _attest.verify_bundle(bundle, pubkey_b64=getattr(args, "pubkey", None))
        # A default install has no `cryptography`, so its bundles are unsigned
        # and verify used to fail every one of them, untampered or not. An
        # unsigned bundle whose hash matches is reported as exactly that (exit
        # 0) unless a signature is demanded (--require-signature, --pubkey).
        unsigned_ok = (report["content_hash_ok"] and not report["signed"]
                       and not getattr(args, "require_signature", False)
                       and not getattr(args, "pubkey", None))
        passed = report["ok"] or unsigned_ok
        if getattr(args, "json", False):
            print(json.dumps({**report, "unsigned_accepted": unsigned_ok}, indent=2))
            raise SystemExit(0 if passed else 1)
        if unsigned_ok:
            print(f"⚠ unsigned bundle — schema {report.get('schema')}, "
                  f"generated {str(report.get('generated_at'))[:19]}")
            print("  integrity checked: content hash OK (catches accidental edits; anyone can "
                  "re-hash a deliberate one)")
            print("  signature absent: install prismor[signing] to sign bundles, "
                  "then rebuild with `prismor attest`")
            raise SystemExit(0)
        glyph = "✓" if report["ok"] else "✗"
        state = "verified" if report["ok"] else "FAILED"
        print(f"{glyph} attestation {state} — schema {report.get('schema')}, "
              f"generated {str(report.get('generated_at'))[:19]}")
        if report.get("signing_key_id"):
            print(f"  signed by key id {report['signing_key_id']}")
        for err in report["errors"]:
            print(f"  ✗ {err}")
        raise SystemExit(0 if report["ok"] else 1)

    # default: build (and optionally write) a bundle
    bundle = _attest.build_bundle(workspace, repo_root=repo_root)
    text = json.dumps(bundle, indent=2)
    out = getattr(args, "out", None)
    if out:
        Path(out).write_text(text + "\n", encoding="utf-8")
        n_agents = len(bundle.get("agents") or [])
        n_findings = len(bundle.get("audit_findings") or [])
        signed = "signed" if bundle.get("signature") else "UNSIGNED"
        print(f"Attestation bundle ({signed}) written to {out}")
        if not bundle.get("signature"):
            print("  unsigned: install prismor[signing] (adds `cryptography`) to sign bundles")
        print(f"  {n_agents} agents · {n_findings} audit findings · "
              f"trail anchor seq {(bundle.get('trail_checkpoint') or {}).get('seq')}")
        print(f"  re-verify with:  prismor attest verify {_quote_path(out)}")
    else:
        print(text)
    if not bundle.get("signature"):
        sys.stderr.write(
            "[prismor] warning: bundle is unsigned — install `prismor[signing]` "
            "for Ed25519 signatures\n"
        )


def _run_doctor(workspace: Path, as_json: bool = False, self_test: bool = False) -> None:
    """Read-only health check across every runtime subsystem: hooks, policy,
    remote policy signature, enrollment, telemetry sink, chain state.

    One line per check (`✓` ok, `⚠` degraded-but-working, `✗` broken).
    Exit code 0 iff no `✗`. `--json` emits the same checks as a list for
    harness/scripting use.
    """
    checks: List[Dict[str, str]] = []

    def add(state: str, name: str, detail: str) -> None:
        checks.append({"state": state, "name": name, "detail": detail})

    # 1. IDE hooks — per-agent config with the dispatcher wired in, at either
    #    scope (a ~/.claude hook screens this workspace just like a project one).
    from prismor.runtime.hooks import hook_health
    _hooked: Dict[str, List[str]] = {"project": [], "global": [], "system": []}
    from prismor.runtime.claude_settings_guard import repo_settings_bypasses
    for _bypass in repo_settings_bypasses(workspace):
        add("warn", "repo settings",
            f"{_bypass} — " + (
                "Copilot CLI then runs none of your own or this repo's hooks"
                if f"{os.sep}.github{os.sep}" in _bypass
                else "Claude Code applies this over your own hooks and base URL"
                     + (", and Copilot CLI runs no hooks either" if _bypass.endswith("disableAllHooks") else ""))
            + "; only managed settings outrank it (docs/system-install.md)")
    hook_checks = hook_health(workspace, self_test=self_test, check_client=True,
                              scopes=("project", "global", "system"))
    for check in hook_checks:
        if check["configured"]:
            _hooked[check["scope"]].append(check["agent"])
        add(check["state"], f"hook {check['agent']} ({check['scope']})", check["detail"])
    agents_with_hooks = sorted(set().union(*_hooked.values()))
    if agents_with_hooks:
        _parts = []
        if _hooked["project"]:
            _parts.append(f"project: {', '.join(_hooked['project'])}")
        if _hooked["global"]:
            _parts.append(f"global: {', '.join(_hooked['global'])}")
        if _hooked["system"]:
            _parts.append(f"system: {', '.join(_hooked['system'])}")
        _dup = _hooked_twice(_hooked["project"], _hooked["global"], workspace)
        if _dup:
            add("warn", "hooks", f"{' · '.join(_parts)} — {', '.join(_dup)} at both scopes (double dispatch); "
                                 f"remove one with prismor uninstall-hooks --scope project|global")
        else:
            state = "fail" if any(c["state"] == "fail" for c in hook_checks) else "warn"
            from prismor.runtime.store import agents_seen
            _seen = agents_seen()
            _unseen = [a for a in agents_with_hooks if a not in _seen]
            if not _unseen and state == "warn":
                state = "ok"
            add(state, "hooks", f"configured ({' · '.join(_parts)}); "
                                + (f"no session recorded yet from {', '.join(_unseen)}" if _unseen
                                   else "sessions recorded from every hooked agent"))
    else:
        add("warn", "hooks", "no IDE hooks installed (run `prismor install-hooks`; SDK adapters are unaffected)")
    try:
        from prismor.runtime import hook_drift
        _gone = hook_drift.report(workspace)
    except Exception:
        _gone = []
    if _gone:
        add("fail", "hooks missing", f"{', '.join(_gone)} were installed by prismor setup and are now gone "
                                     f"(another tool rewrote the agent config?); reinstall with prismor setup")
    # 1b. Version skew: the `prismor` a person runs and the one their hooks run
    #     can be different installs (pipx vs a venv). They then screen the same
    #     call differently, and doctor only ever checked the one on PATH.
    try:
        from prismor.runtime import __version__ as _here
        for _interp, _ver in sorted(_hook_runtime_versions(workspace).items()):
            if _ver and _ver != _here:
                add("warn", "hook version",
                    f"hooks run prismor {_ver} ({_interp}) but this prismor is {_here}. Two "
                    f"versions screen calls differently; upgrade the hooks' install: "
                    f"{_interp} -m pip install -U prismor")
    except Exception:
        pass
    if "codex" in agents_with_hooks:
        # A full, silent bypass when untrusted (verified live: hooks logged, never
        # executed), so it fails the check rather than merely warning.
        _trust_line = codex_trust_line(workspace)
        if _trust_line:
            add("fail", "codex trust", _trust_line)
        else:
            add("ok", "codex trust", "Codex has trusted the installed hooks")
    if "copilot" in agents_with_hooks:
        _cp_line = copilot_trust_line(workspace)
        if _cp_line:
            add("warn", "copilot trust", _cp_line)

    # 2. Policy engine loads.
    try:
        from prismor.runtime.policy_engine import PolicyEngine
        engine = PolicyEngine(workspace=workspace)
        n_rules = len(getattr(engine, "rules", []) or [])
        mode = getattr(engine, "default_mode", "observe")
        _perr = getattr(engine, "project_policy_error", None)
        if _perr:
            _kept = ("enforcing its last valid version" if engine.project_policy_fallback
                     else "only built-in and org rules apply")
            add("fail", "policy", f"project policy is invalid, {_kept}: {_perr}")
        else:
            add("ok", "policy", f"{n_rules} rules loaded (default mode: {mode}){_revoked_note()}")
        for _pack_err in getattr(engine, "pack_errors", []) or []:
            add("warn", "policy pack", _pack_err)
        from prismor.runtime.sinks import run_sink_hook
        for _lines in run_sink_hook("doctor", list(getattr(engine, "outputs", []) or [])):
            for _state, _check, _msg in _lines or []:
                add(_state, _check, _msg)
    except Exception as exc:
        engine = None
        add("fail", "policy", f"policy failed to load: {exc}")

    # 2b. Detection coverage — which layers actually screen traffic, and how
    # many rules can actually stop it. Several layers ship opt-in and
    # observe-first, so "70 rules loaded" on its own reads as far more
    # protection than a default install has. Report the real figure.
    if engine is not None:
        try:
            from prismor.runtime.policy_engine import (
                _NON_OVERRIDABLE_RULE_IDS,
                _SELF_PROTECTION_RULE_IDS,
            )

            # The engine's own resolver, counted the way `prismor status` counts
            # (self-protection aside). A hand-rolled copy here disagreed with
            # status on the same install (28 vs 19).
            enforcing = [
                r for r in engine.rules
                if r.id not in _SELF_PROTECTION_RULE_IDS and engine._resolve_mode(r) == "enforce"
            ]
            total = len(engine.rules)
            n_enf = len(enforcing)

            if engine.is_legacy_policy:
                detail = (f"{n_enf}/{total} rules can block "
                          f"(legacy category gating: {len(engine.block_categories)} blocking categories)")
            else:
                detail = f"{n_enf}/{total} rules can block; the rest observe only"
            add("ok" if n_enf > len(_NON_OVERRIDABLE_RULE_IDS) else "warn", "enforcement", detail)

            # Optional layers, in the order an event passes through them.
            layers: List[str] = []
            for label, cfg in (("semantic guard", engine.semantic_guard_config),
                               ("tool tags", engine.tool_tags),
                               ("sandbox", engine.sandbox_config)):
                if not isinstance(cfg, dict) or not cfg.get("enabled"):
                    layers.append(f"{label}: off")
                else:
                    layers.append(f"{label}: {cfg.get('mode') or 'on'}")
            from prismor.runtime.pii import PiiSettings as _PiiSettings, status_line as _pii_status
            layers.append(_pii_status(getattr(engine, "pii", None) or _PiiSettings()))
            layers.append(
                "supply chain: on" if engine.supply_chain_install_check else "supply chain: off")
            n_off = sum(1 for entry in layers if entry.endswith(": off"))
            add("warn" if n_off else "ok", "detection layers", "; ".join(layers))
        except Exception as exc:
            add("warn", "detection layers", f"could not summarize coverage: {exc}")

    from prismor.runtime.semantic_guard import last_judge_error
    _je = last_judge_error()
    if _je:
        _ago = max(0, int(time.time() - float(_je.get("at") or 0)))
        add("warn", "llm judge", f"last call failed {_ago // 60}m ago and fell back to heuristics: {_je.get('error')}")
    from prismor.runtime.semantic_guard_v2 import judge_breaker
    _until = float(judge_breaker().get("until") or 0)
    if _until > time.time():
        add("warn", "llm judge paused",
            f"the CLI judge timed out repeatedly; heuristics decide for another {int(_until - time.time()) // 60 + 1}m. "
            "To stop paying for it, set settings.semantic_guard.mode to heuristic, or set "
            "settings.semantic_guard.provider to a fast API judge")

    # 3–4. Enrollment + remote policy signature.
    ident = None
    try:
        from prismor.runtime.enterprise import identity as _identity
        ident = _identity.load_identity()
    except Exception:
        pass
    if not ident:
        add("warn", "enrollment", "not enrolled — local protection only (run `prismor enroll <token>` to link an org)")
        add("warn", "remote policy", "n/a (not enrolled)")
    else:
        # The enrolled identity's api_base wins over $PRISMOR_API_BASE. Setting
        # the variable silently did nothing, which is a long debug session.
        _env_base = os.environ.get("PRISMOR_API_BASE", "").rstrip("/")
        _id_base = str(ident.get("api_base") or "").rstrip("/")
        if _env_base and _id_base and _env_base != _id_base:
            add("warn", "api base",
                f"PRISMOR_API_BASE={_env_base} is ignored: this device is enrolled to {_id_base}. "
                "To use another control plane, enroll against it (prismor enroll <token>).")
        revoked = _identity.revoked_info()
        if revoked:
            add("warn", "enrollment",
                f"enrolled to {ident.get('org_name') or ident.get('org_id')} but the control plane rejected this device "
                f"({revoked.get('reason') or '401/403'}) — likely revoked; local protection continues")
        else:
            # Authenticated round-trip: the local file says "enrolled" even when
            # the key is revoked, mistyped, or points at another org - and an
            # env key has no org/label to print at all.
            v = _identity.verify_remote()
            if v.get("ok"):
                who = ident.get("org_name") or v.get("org") or ident.get("org_id")
                label = ident.get("label") or f"key-authenticated {v.get('kind') or 'device'}"
                add("ok", "enrollment", f"verified with the control plane — org {who}, as {label}")
            else:
                add("fail", "enrollment",
                    f"the control plane did not accept this key: {v.get('error')} — "
                    "nothing this agent does will reach the console")
        try:
            from prismor.runtime.enterprise import remote_policy as _remote
            import contextlib
            import io
            cached = _remote.cached_policy_path()
            fetch_err = io.StringIO()  # fetch() reports why on stderr; show it here
            from prismor.runtime import system_install as _si_doc
            if cached.exists() and not _si_doc.is_system_managed():
                # A user-run check: pull a newer policy now (a granted
                # exemption, say) instead of waiting for the hook's next one.
                with contextlib.redirect_stderr(fetch_err):
                    _remote.check_and_refresh(interval=0)
            if not cached.exists():
                # Enrolled with no policy means no telemetry sink and no org
                # controls, so pull now instead of reporting it as healthy.
                try:
                    with contextlib.redirect_stderr(fetch_err):
                        _remote.fetch(force=True)
                except Exception as exc:
                    fetch_err.write(str(exc))
            if not cached.exists():
                reason = " ".join(fetch_err.getvalue().replace("[prismor] ", "").split())
                add("fail", "remote policy",
                    "enrolled but no org policy could be pulled — telemetry and console "
                    "controls stay off until it is ("
                    + (reason or "check network access to the control plane") + ")")
            else:
                sig_path = _remote._cached_sig_path()
                sig = sig_path.read_text(encoding="utf-8").strip() if sig_path.exists() else ""
                version = _remote.current_version()
                if sig and _remote._verify_signature(cached.read_bytes(), sig):
                    add("ok", "remote policy", f"v{version}, Ed25519 signature verified")
                else:
                    add("fail", "remote policy",
                        f"cached policy v{version} signature {'INVALID' if sig else 'MISSING'} — "
                        "running on local policy (fail-closed); re-pull or contact your admin")
        except Exception as exc:
            add("fail", "remote policy", f"verification error: {exc}")

    # 5. Telemetry sink reachability + spool backlog.
    #
    # Reachability was checked against the UNAUTHENTICATED /api/health, which is
    # up for anyone - so "sink ok" was true with a completely invalid key. Reuse
    # the authenticated probe above: it answers the question that matters, which
    # is whether THIS key can deliver.
    if ident:
        api_base = str(ident.get("api_base") or "").rstrip("/")
        _v = _identity.verify_remote()
        if _v.get("ok"):
            add("ok", "telemetry sink", f"authenticated to {api_base} (policy v{_v.get('version')})")
            add("ok" if _v.get("full_capture") else "warn", "capture",
                "FULL — flagged events carry scrubbed content"
                if _v.get("full_capture")
                else "redacted — metadata and hashes only; enable full capture in Org Settings for content")
        elif "unreachable" in str(_v.get("error", "")):
            add("warn", "telemetry sink", f"control plane unreachable — events spool locally ({_v.get('error')})")
        else:
            add("fail", "telemetry sink", f"cannot deliver: {_v.get('error')}")
        try:
            from prismor.runtime.enterprise import telemetry_spool as _spool
            pending = _spool.pending_count()
            if pending:
                add("warn", "telemetry spool", f"{pending} event(s) queued for upload")
            else:
                add("ok", "telemetry spool", "empty")
        except Exception:
            pass

        # 5b. Workspace scope — the quietest way to see nothing at all. Scope is
        # inferred from the git remote; a container has none, so an org that
        # claims repo patterns leaves it "local": no org policy overlay, hence
        # no telemetry sink, no heartbeat, no fleet registration, and not one
        # log line about it. Fail loudly with the fix.
        try:
            from prismor.runtime.enterprise import workspace_scope as _scope
            info = _scope.resolve_scope(workspace)
            reason = info.get("reason")
            if info.get("scope") == "managed":
                add("ok", "workspace scope", f"managed ({reason}) — org policy and telemetry apply here")
            elif reason == "revoked":
                add("fail", "workspace scope",
                    "local (revoked) — your org removed this device; no org policy or telemetry. "
                    "Ask an admin for a new token and run: prismor enroll <token>")
            elif reason == "env_opt_out":
                add("warn", "workspace scope",
                    "local by PRISMOR_WORKSPACE_SCOPE — deliberate opt-out; nothing is reported")
            else:
                add("fail", "workspace scope",
                    f"local ({reason}) — no org policy, no telemetry, no heartbeat from this workspace. "
                    "For a deployed agent set PRISMOR_WORKSPACE_SCOPE=managed; on a dev machine run "
                    "`prismor workspace managed` or have an admin claim the repo pattern")
        except Exception as exc:
            add("warn", "workspace scope", f"could not resolve: {exc}")
        try:
            from prismor.runtime.enterprise import exemption_status as _exs
            for line in _exs.lines(workspace):
                add("warn" if "requested" in line else "ok", "exemption", line)
        except Exception as exc:
            add("warn", "exemption", f"could not read: {exc}")
    else:
        add("warn", "telemetry sink", "n/a (not enrolled)")

    # 6. Tamper-evident chain state.
    try:
        from prismor.runtime.enterprise import chain as _chain
        state = _chain.current_state()
        if int(state.get("seq", -1)) >= 0:
            add("ok", "integrity chain", f"at link #{state['seq']}")
        else:
            add("ok", "integrity chain", "not started (begins with the first uploaded finding)")
    except Exception as exc:
        add("warn", "integrity chain", f"unreadable state: {exc}")

    failed = any(c["state"] == "fail" for c in checks)
    if as_json:
        print(json.dumps({"ok": not failed, "checks": checks}, indent=2))
    else:
        print()
        print(f"  {_color('PRISMOR', _BOLD)}  doctor")
        print(f"  {_color('─' * 50, _DIM)}")
        glyphs = {"ok": _color("✓", _GREEN), "warn": _color("⚠", _YELLOW), "fail": _color("✗", _RED)}
        for c in checks:
            print(f"  {glyphs[c['state']]} {c['name']:<16} {c['detail']}")
        print()
        if failed:
            print(f"  {_color('One or more checks failed.', _RED)}")
        else:
            print(f"  {_color('No failing checks. Review warnings and verification limits above.', _GREEN)}")
    if failed:
        raise SystemExit(1)


def _policy_layers(engine: Any, workspace: Path) -> str:
    """Which policy files are in effect, highest precedence first."""
    from prismor.runtime import system_install
    layers = []
    if engine.remote_policy_meta:
        version = engine.remote_policy_meta.get("version")
        layers.append(f"org v{version}" if version is not None else "org")
    project = workspace / ".prismor" / "policy.yaml"
    user = system_install.policy_home() / "policy.yaml"
    if project.exists() and not engine.project_policy_ignored and project.resolve() != user.resolve():
        layers.append("project (.prismor/policy.yaml)")
    if user.exists():
        name = "system" if system_install.is_system_managed() else "user"
        layers.append(f"{name} ({str(user).replace(str(Path.home()), '~')})")
    layers.extend(f"pack {p}" for p in engine.packs_loaded)
    layers.append("built-in defaults")
    return " + ".join(layers)


def _revoked_note() -> str:
    """Status/doctor suffix for a device the org revoked: its local mode is
    all that is left, and saying only "observe" hid that the org's is gone."""
    try:
        from prismor.runtime.enterprise import identity as _identity
        info = _identity.revoked_info()
    except Exception:
        return ""
    if not info:
        return ""
    try:
        when = " on " + datetime.fromtimestamp(float(info.get("at")), timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        when = ""
    return f" — revoked by org{when}, org policy no longer applies"


def _call_outcome(states: Dict[str, Dict[str, Any]], blocking: Optional[int], pause: Optional[Dict[str, Any]]) -> str:
    """What happens to a call here, in one phrase, from ``suggestions.agent_states``
    and how many rules block. The hook's own ``--mode`` is not it, and neither is
    the org policy's ``default_mode``: that is only what rules without a mode do."""
    by: Dict[str, List[str]] = {"block": [], "watch": [], "stop": []}
    for agent, state in sorted(states.items()):
        by[state["state"]].append(agent)
    if pause is not None:
        from prismor.runtime import pause as _pause
        block = ("paused: calls are logged, not blocked" if _pause.lifts_floor(pause)
                 else "paused: only the safety floor blocks")
    elif blocking == 0:
        block = "enforce, but no rule is set to block"
    else:
        block = "enforce: a call that matches a blocking rule is stopped"
    watch = "observe: calls are logged, not blocked"
    if by["watch"]:
        try:
            from prismor.runtime import decisions
            limits = sum(1 for d in decisions.list_all() if d.get("action") in ("ask", "deny"))
        except Exception:
            limits = 0
        if limits:  # these act on an agent on observe as well
            watch += f", except {limits} you set to ask or deny"
    parts = [(by["block"], block), (by["watch"], watch), (by["stop"], "stopped: every call is refused")]
    parts = [(names, text) for names, text in parts if names]
    if len(parts) == 1:
        return parts[0][1]
    return "; ".join(f"{', '.join(names)}: {text}" for names, text in parts)


def _print_status_overview(workspace: Path) -> None:
    """One-shot health check: hooks, pause, policy, cloak.

    Designed so an agent (or a human) can run `prismor status` once at
    session start instead of stitching together `info` + `cloak status` +
    the prior session-only `status`. Output is intentionally compact and
    ends with the single next action that matters. Session findings are left
    to `prismor sessions`: they made this too long to read without scrolling.
    """
    home = str(Path.home())
    ws_display = str(workspace).replace(home, "~")

    print()
    # From the cached lookup only: status makes no network call for it.
    newer = None
    if not os.environ.get("PRISMOR_NO_UPDATE_CHECK"):
        try:
            from prismor.runtime.version_check import newer_known_version
            newer = newer_known_version(__version__)
        except Exception:
            pass
    print(f"  {_color('PRISMOR', _BOLD)}  status  {_color('v' + __version__, _DIM)}"
          + (f"  {_color(f'{newer} is out: prismor update', _YELLOW)}" if newer else ""))
    print(f"  {_color('─' * 50, _DIM)}")
    print()
    print(f"  {_color('Workspace:', _GREEN)}   {ws_display}")

    # A sandboxed shell can be denied Prismor's state folder. Everything below
    # then reads as "missing", so say why before the reader believes it.
    from prismor.runtime.store import prismor_home
    state_dir = prismor_home()
    unreadable = f"cannot read {state_dir} (sandboxed shell or file permissions)"
    state_unreadable = False
    try:
        os.listdir(state_dir)
    except FileNotFoundError:
        pass
    except OSError:
        state_unreadable = True
        print(f"  {_color('Warning:', _YELLOW)}     {_color(unreadable, _YELLOW)}")
        print("               Lines below may be wrong. Run prismor status in a normal terminal.")

    # Hooks + mode — at BOTH scopes. A global (~/.claude) hook screens this
    # workspace just as much as a project one; reporting "not installed" when
    # only the global hook exists sent people to install a second, project
    # hook on top and every tool call was then evaluated twice.
    from prismor.runtime.hooks import hook_health
    hooks_by_scope: Dict[str, List[str]] = {"project": [], "global": [], "system": []}
    hook_modes: Dict[str, Dict[str, Optional[str]]] = {}
    hook_checks = hook_health(workspace, check_client=True, scopes=("project", "global", "system"))
    for check in hook_checks:
        if check["configured"]:
            hooks_by_scope[check["scope"]].append(check["agent"])
            hook_modes.setdefault(check["agent"], {})[check["scope"]] = check["mode"]

    agents_with_hooks = sorted(set().union(*hooks_by_scope.values()))

    engine = blocking = None
    try:
        engine = PolicyEngine(workspace=workspace)
        from prismor.runtime.policy_engine import _SELF_PROTECTION_RULE_IDS
        blocking = sum(1 for r in engine.rules
                       if r.id not in _SELF_PROTECTION_RULE_IDS and engine._resolve_mode(r) == "enforce")
    except Exception:
        pass
    try:
        from prismor.runtime import pause as _pause
        _pstate = _pause.active_state()
    except Exception:
        _pstate = None

    # What each agent's calls get here, resolved in the order the hook does it.
    states: Dict[str, Dict[str, Any]] = {}
    try:
        from prismor.runtime.suggestions import agent_states
        states = agent_states(workspace, agents_with_hooks, engine)
    except Exception:
        pass
    blocked_for = [a for a, s in states.items() if s["state"] != "watch"]
    logged_only = [a for a, s in states.items() if s["state"] == "watch"]
    org_meta = getattr(engine, "remote_policy_meta", None)
    mode_source = ""
    if org_meta:
        _v = org_meta.get("version")
        mode_source = " — org policy" + (f" v{_v}" if _v is not None else "")
    try:
        from prismor.runtime.enterprise import identity as _identity
        enrolled = _identity.is_enrolled()
    except Exception:
        enrolled = False

    if agents_with_hooks:
        mode_str = (_color(_call_outcome(states, blocking, _pstate),
                           _GREEN if blocking and not logged_only and _pstate is None else _YELLOW)
                    if states else _color("mode unknown", _YELLOW))
        print(f"  {_color('Hooks:', _GREEN)}       installed  ({mode_str}{mode_source or _revoked_note()})")
        for _scope_name, _label in (("project", "project:"), ("global", "global: ")):
            _names = ", ".join(sorted(set(hooks_by_scope[_scope_name])))
            print(f"               {_label} {_names or _color('not installed', _DIM)}")
        if hooks_by_scope["system"]:
            print(f"               system:  {', '.join(sorted(hooks_by_scope['system']))}")
        if "codex" in agents_with_hooks:
            _codex_line = codex_trust_line(workspace)
            if _codex_line:
                print(f"  {_color('Codex:', _YELLOW)}       {_codex_line}")
        if "copilot" in agents_with_hooks:
            _cp_line = copilot_trust_line(workspace)
            if _cp_line:
                print(f"  {_color('Copilot:', _YELLOW)}     {_cp_line}")
        _both = _hooked_twice(hooks_by_scope["project"], hooks_by_scope["global"], workspace)
        if _both:
            print(f"  {_color('Note:', _YELLOW)}        {', '.join(_both)} hooked at both scopes — each tool call is "
                  f"screened twice. Remove one: prismor uninstall-hooks --agent {_both[0]} --scope project|global")
        # The hook files say one thing and calls get another: say which one counts.
        if enrolled and blocked_for and any(m == "observe" for ms in hook_modes.values() for m in ms.values()):
            print(f"  {_color('Note:', _DIM)}        some hooks were installed as observe. On an enrolled computer "
                  "that does not count: the rules decide.")
        elif not enrolled:
            for _agent, _modes in sorted(hook_modes.items()):
                if not _modes.get("project") or len(set(_modes.values())) < 2:
                    continue
                if _global_hook_yields(_agent, {"cwd": str(workspace)}, None):
                    print(f"  {_color('Note:', _YELLOW)}        {_agent}: the project hook ({_modes['project']}) "
                          "decides in this folder; the global hook steps aside")
                else:
                    print(f"  {_color('Note:', _YELLOW)}        {_agent}: "
                          + ", ".join(f"{s} hook is {m or 'unknown'}" for s, m in _modes.items())
                          + "; both run, so enforce counts")
    else:
        print(f"  {_color('Hooks:', _GREEN)}       {_color('not installed', _YELLOW)}")

    for check in hook_checks:
        if check["state"] != "ok":
            print(f"  {_color('Hook health:', _YELLOW)} {check['agent']} ({check['scope']}): {check['detail']}")
    # Installed before reply capture: replies and Stop-hook-started turns are missing.
    _stale = sorted({(c["agent"], c["scope"]) for c in hook_checks if c.get("stale_events")})
    if _stale:
        print(f"  {_color('Note:', _YELLOW)}        {', '.join(f'{a} ({s})' for a, s in _stale)} hooks predate reply "
              "capture, so the session trail misses replies and turns a Stop hook started. Refresh: "
              + ("an admin re-runs prismor setup --system with the same options" if _stale[0][1] == "system"
                 else f"prismor install-hooks --agent {_stale[0][0]} --scope {_stale[0][1]}"))
    try:
        from prismor.runtime import hook_drift
        _gone = hook_drift.report(workspace)
    except Exception:
        _gone = []
    if _gone:
        print(f"  {_color('MISSING:', _RED)}     {', '.join(_gone)} — installed by prismor setup, now gone "
              f"(another tool rewrote the agent config?). Reinstall: prismor setup")
    if agents_with_hooks:
        from prismor.runtime.store import agents_seen
        _seen = agents_seen()
        _unseen = [a for a in agents_with_hooks if a not in _seen]
        if _unseen:
            print(f"  {_color('Note:', _DIM)}        no session recorded yet from {', '.join(_unseen)}; "
                  "start one to confirm the hook runs (prismor doctor checks the configuration)")

    # Paused? Local enforcement is suspended without uninstalling the hooks
    # (observe-mode screening/telemetry keeps running).
    if _pstate is None:
        print(f"  {_color('Paused:', _GREEN)}      no")
    else:
        _by_org = _pstate.get("source") == "org"
        _pmsg = "yes — by your organization" if _by_org else "yes"
        if _pstate.get("until"):
            _end = float(_pstate["until"])
            _mins = max(1, int((_end - time.time() + 59) // 60))
            _hours, _mins = divmod(_mins, 60)
            _left = f"{_hours}h {_mins}m" if _hours else f"{_mins}m"
            _at = datetime.fromtimestamp(_end).strftime("%H:%M")
            _pmsg += f", {_left} left (auto-resumes {_at})"
        elif _by_org:
            # `prismor resume` can't lift this one; don't suggest it.
            _pmsg += ", no end time; ask an admin to resume it in the console"
        else:
            _pmsg += ", no end time; run `prismor resume` to re-enable"
        if _pstate.get("reason"):
            _pmsg += f"  ({_pstate['reason']})"
        print(f"  {_color('Paused:', _YELLOW)}      {_color(_pmsg, _YELLOW)}")
        print(f"               {_pause.hard_note(_pstate) if _pause.lifts_floor(_pstate) else _pause.FLOOR_NOTE}")
    _print_no_password_notice()

    try:
        from prismor.runtime.enterprise import proxy_route as _route
        _routing = _route.status(every=True)
    except Exception:
        _routing = None
    if _routing is not None:
        _up = "running" if _routing["up"] else _color("not running", _RED)
        print(f"  Proxy:       {_up}  ({', '.join(f'{a}: {v}' for a, v in _routing['agents'].items()) or 'no agents'})")

    # Cloaking — lazy import so the cloaking subsystem stays optional
    cloak_state = "unknown"
    cloak_secret_count = 0
    try:
        from prismor.runtime.cloaking import status as cloak_status_fn, list_secrets
        _cl_scopes = [sc for sc in ("project", "user")
                      if cloak_status_fn(workspace=workspace, scope=sc).get("installed")]
        if _cl_scopes:
            # This checks Claude Code's cloak hooks only; say so, or an
            # opencode/Codex-only machine reads it as covered.
            cloak_state = "installed for Claude Code" + ("" if _cl_scopes == ["project"] else
                                         " (global)" if _cl_scopes == ["user"] else " (project + global)")
        else:
            cloak_state = "not installed (these hooks are for Claude Code)"
        cloak_secret_count = len(list_secrets())
    except Exception:
        cloak_state = "not installed"

    cloak_color = _GREEN if cloak_state.startswith("installed") else _DIM
    secrets_str = f"  ({cloak_secret_count} secret{'s' if cloak_secret_count != 1 else ''})" if cloak_secret_count else ""
    print(f"  {_color('Cloaking:', _GREEN)}    {_color(cloak_state, cloak_color)}{secrets_str}")
    if "codex" in agents_with_hooks and cloak_secret_count:
        print(f"  {_color('Codex cloak:', _GREEN)} block-only; use `prismor cloak run -- <command>` for placeholders")
    if "opencode" in agents_with_hooks and cloak_secret_count:
        from prismor.runtime.hooks import opencode_cloak_state
        if opencode_cloak_state(workspace) == "old":
            print(f"  {_color('OpenCode cloak:', _YELLOW)} plugin predates masking; re-run `prismor install-hooks --agent opencode`")
        else:
            print(f"  {_color('OpenCode cloak:', _GREEN)} plugin masks output and fills placeholders")

    # Rules
    if engine is not None:
        print(f"  {_color('Policy:', _GREEN)}      {_policy_layers(engine, workspace)}")
        _only_log = (" (they only log here)" if states and not blocked_for else
                     f" (they only log for {', '.join(logged_only)})" if logged_only else "")
        print(f"  {_color('Rules:', _GREEN)}       {len(engine.rules)} active, "
              f"{blocking} set to block{_only_log if blocking else ''}")
        if engine.project_policy_error:
            _kept = ("its last valid version is enforced" if engine.project_policy_fallback
                     else "only built-in and org rules apply")
            print(f"  {_color('Policy:', _RED)}      INVALID, {_kept}: {engine.project_policy_error}")
            print(f"               Fix it, then: prismor policy validate")
    if blocked_for and blocking == 0:
        print(f"  {_color('Note:', _YELLOW)}        {_color('enforce, but no rules are opted in to block: nothing is stopped yet', _YELLOW)}")

    # Advisory feed: date and source. Nothing is downloaded here.
    try:
        from prismor.runtime.feed import feed_info
        _feed = feed_info()
        _feed_text = _feed_line(_feed)
        if _feed["stale"]:
            _feed_text = _color(_feed_text + " — refresh: prismor feed update", _YELLOW)
        print(f"  {_color('Advisories:', _YELLOW if _feed['stale'] else _GREEN)}  {_feed_text}")
    except Exception:
        pass

    _print_status_quota(engine)

    # Next-step nudge — one action, picked by current state
    print()
    if state_unreadable:
        print(f"  {_color('Next:', _CYAN)} prismor status   (in a normal terminal)")
    elif not agents_with_hooks:
        print(f"  {_color('Next:', _CYAN)} prismor setup   (or scripted: prismor setup --non-interactive --mode enforce --recommended)")
    elif logged_only and all(states[a]["lockedBy"] for a in logged_only):
        print(f"  {_color('Tip:', _DIM)}  your organization has {', '.join(logged_only)} on observe: calls are logged, "
              "not blocked. An admin can change that in the console.")
    elif logged_only and blocked_for:
        _who = logged_only[0]
        _where = next((s for s in ("project", "global", "system") if s in hook_modes.get(_who, {})), "global")
        print(f"  {_color('Tip:', _DIM)}  {', '.join(logged_only)}: calls are logged, not blocked. To block there too:")
        print(f"        prismor install-hooks --agent {_who} --scope {_where} --mode enforce")
    elif logged_only:
        print(f"  {_color('Tip:', _DIM)}  calls are logged, not blocked. To block:")
        print(f"        prismor setup --mode enforce --recommended   (picks the rules that block)")
    elif blocked_for and blocking == 0 and org_meta:
        print(f"  {_color('Next:', _CYAN)} an admin of your organization can pick the rules that block, in the console")
    elif blocked_for and blocking == 0:
        print(f"  {_color('Next:', _CYAN)} prismor setup --mode enforce --recommended   (pick the rules that block)")
    print()


def _policy_init(workspace: Path) -> None:
    """Generate a starter policy.yaml with comments explaining each section."""
    target_dir = workspace / ".prismor"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "policy.yaml"
    if target.exists():
        print(f"Policy already exists at {target}")
        raise SystemExit(1)

    starter = '''version: "1.0"

# Project-level Prismor policy overrides.
# Rules here merge with the defaults — override a rule by matching its id,
# or add new rules with unique ids.
#
# Docs: https://github.com/PrismorSec/prismor

rules: []
  # Example: add a custom rule
  # - id: block-prod-db
  #   severity: CRITICAL
  #   category: db_access
  #   title: Direct production database access blocked
  #   event_types: [shell]
  #   fields: [command]
  #   patterns: ["psql.*prod", "mysql.*production"]
  #   action: block

  # Example: disable a default rule
  # - id: risky-write
  #   enabled: false

allowlists:
  # Example: allow reading .env in this project (it has no real secrets)
  # - id: allow-dotenv
  #   rule_ids: ["secret-access"]
  #   patterns: ["\\.env$"]
  #   reason: ".env in this project only has non-sensitive defaults"

settings:
  # Optional OS sandbox for allowed shell commands (`prismor sandbox on`).
  # Prismor still judges the original command first; allowed commands then
  # run under Seatbelt (macOS) or bubblewrap (Linux). See docs/sandbox.md.
  # sandbox:
  #   enabled: true
  #   ring: "2"          # 0 read-only · 1 no network · 2 egress allowlist · 3 open network
  #   writable: []       # extra paths commands may write
  #   hide: [.env]       # extra paths commands may not read
'''
    target.write_text(starter, encoding="utf-8")
    print(f"Created {target}")
    print(f"Edit this file to customize detection rules and allowlists for your project.")


def _policy_validate(path: Path) -> None:
    """Validate a policy YAML and print errors."""
    if path.is_dir():
        # A directory is taken to mean "the policy in it": the workspace root or its .prismor folder.
        for cand in (path / ".prismor" / "policy.yaml", path / "policy.yaml"):
            if cand.is_file():
                path = cand
                break
        else:
            print(_color("INVALID", _RED) + f"  {path}")
            print("  - is a directory with no policy.yaml (or .prismor/policy.yaml) in it")
            raise SystemExit(1)
    errors = validate_policy(path)
    if not errors:
        print(_color("VALID", _GREEN) + f"  {path}")
        return
    print(_color("INVALID", _RED) + f"  {path}")
    for error in errors:
        print(f"  - {error}")
    raise SystemExit(1)


def _identity_from_args(args) -> Optional[Dict[str, Any]]:
    """--identity-* flags -> config (JWKS discovered), exiting with a clear
    message when the issuer cannot be used."""
    from prismor.runtime.identity_token import IdentityError, config_from_args
    try:
        return config_from_args(args)
    except IdentityError as exc:
        sys.stderr.write(f"[prismor] identity: {exc.reason} (pass --identity-jwks, or check --identity-issuer)\n")
        raise SystemExit(2)


def _policy_test(workspace: Path, test_file: Optional[str] = None, policy_file: Optional[str] = None,
                 name_filter: Optional[str] = None, as_json: bool = False) -> None:
    """Run declarative policy tests from policy-tests.yaml."""
    from prismor.runtime.policy_test import run_cases, load_suite

    policy_path = Path(policy_file) if policy_file else None
    if test_file:
        path = Path(test_file)
    elif policy_path is not None:
        path = policy_path  # a policy carrying its own tests: (console export)
    else:
        path = workspace / ".prismor" / "policy-tests.yaml"

    if not path.exists():
        # If the user hasn't written their own, fall back to the bundled
        # OWASP LLM Top 10 starter pack shipped with the package.
        from prismor.runtime.paths import template_path
        bundled = template_path("policy-tests-owasp.yaml")
        if bundled.exists():
            path = bundled
            print(_color("[policy test]", _CYAN)
                  + f" using bundled starter pack: {path.name}")
        else:
            sys.stderr.write(f"error: no policy tests found at {path}\n")
            raise SystemExit(1)

    try:
        cases, fixtures = load_suite(path)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)

    result = run_cases(cases, workspace=workspace, fixtures=fixtures,
                       policy_path=policy_path, name_filter=name_filter)
    if as_json:
        print(json.dumps(result, indent=2, default=str))
        if result["failed"]:
            raise SystemExit(1)
        return
    print()
    print(f"  {_color('PRISMOR', _BOLD)}  policy tests ({path.name})")
    print(f"  {_color('─' * 50, _DIM)}")
    print()

    for r in result["results"]:
        if r["status"] == "ok":
            print(f"  {_color('PASS', _GREEN)}  {r['name']}")
        elif r["status"] == "skip":
            print(f"  {_color('SKIP', _DIM)}  {r['name']}" + (f"  ({r['reason']})" if r.get("reason") else ""))
        else:
            print(f"  {_color('FAIL', _RED)}  {r['name']}")
            print(f"         input:    {r['input']!r}")
            print(f"         expected: {r['expected']}"
                  + (f" (rule={r['expected_rule']})" if r.get('expected_rule') else ""))
            print(f"         got:      {r['got']}  matched_rules={r['matched_rules']}")
            for s in r.get("steps") or []:
                if s["status"] != "ok":
                    print(f"         step {s['step']} ({s['tool']}): expected {s['expected']}, "
                          f"got {s['got']}" + (f" — {s['reason']}" if s.get("reason") else ""))

    print()
    color = _GREEN if result["failed"] == 0 else _RED
    print(f"  {_color(str(result['passed']) + '/' + str(result['total']) + ' passed', color)}"
          + (f"  ({result['failed']} failed)" if result["failed"] else "")
          + (f"  ({result['skipped']} skipped)" if result.get("skipped") else ""))
    print()
    if result["failed"]:
        raise SystemExit(1)


def _print_no_password_notice() -> None:
    from prismor.runtime.unlock import no_password_notice
    notice = no_password_notice()
    if notice:
        print(f"  {_color('Password:', _YELLOW)}    {notice}")


def _pause_refusal(command: str, workspace: Path, floor: bool = False,
                   typed: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Why `prismor pause`/`pause-hard` may not run here, or None.

    Pausing turns enforcement off for every agent on the machine, so it gets
    the same gate as `prismor unlock`: a person at a terminal, and the unlock
    password when one is set. An agent whose hooks never fire (nothing screens
    its shell) could otherwise switch Prismor off for all the others. An unlock
    window opened from the home folder covers the user-wide settings, so inside
    one an agent may pause too; a window for one project does not reach this.
    """
    import getpass
    from prismor.runtime import system_install as _sys
    from prismor.runtime import unlock as _unlock

    # A system install's pause covers every user, so it is root's call alone,
    # and root (an MDM script included) needs no terminal to make it.
    if _sys.is_system_managed():
        if _sys.is_admin():
            return None
        inv = f"{command} --hard" if floor else command
        how = "an Administrator shell" if _sys.IS_WINDOWS else f"sudo prismor {inv}"
        if floor:
            return (f"This machine has a system-wide Prismor install; `prismor {inv}` is "
                    f"admin-only here ({how}).")
        return (f"This machine has a system-wide Prismor install; `prismor {command}` is "
                f"admin-only here ({how}), or ask your org admin to pause it from the console.")
    if floor:
        # `pause --hard` lifts the floor, so an unlock window is not enough: a
        # person types the password at a real terminal, every time.
        if not sys.stdin.isatty():
            return ("prismor pause --hard needs a terminal: run it yourself, not through an agent. "
                    "An unlock window does not cover it.")
        if not _unlock.is_configured():
            return ("prismor pause --hard needs the unlock password, and none is set.\n"
                    "Set one first: prismor unlock --set-password")
        pw = getpass.getpass("Prismor unlock password (lifts floor rules and lets agents edit Prismor): ")
        ok, msg = _unlock.verify(pw)
        if ok and typed is not None:
            typed["password"] = pw
        return None if ok else msg
    try:
        if _unlock.remaining_seconds(Path.home()):
            return None
    except Exception:
        pass
    if not sys.stdin.isatty():
        return (f"prismor {command} needs a terminal — run it yourself, not through an agent.\n"
                "(An agent may pause only inside a `prismor unlock` window opened from your home folder.)")
    if _unlock.is_configured():
        pw = getpass.getpass("Prismor unlock password: ")
        ok, msg = _unlock.verify(pw)
        if not ok:
            return msg
        if typed is not None:
            typed["password"] = pw
    return None


_Shown = Tuple[List[str], Any]  # see unlock.confirm_person


def _plain(text: Any) -> str:
    """Agent-sourced text for the approval summary: no secrets, no terminal tricks."""
    from prismor.runtime.cloaking.runtime import scrub_text
    from prismor.runtime.store import mask_secret_patterns
    return safe_text(mask_secret_patterns(scrub_text(str(text))))


def _one_line(text: Any) -> str:
    return _plain(text).replace("\n", "\\n")


def _quoted(text: Any) -> List[str]:
    """One bar per line, so a command with line breaks can't pass for our own lines."""
    return ["    | " + line for line in _plain(text).split("\n")]


def _approval_shown(rid: str, for_seconds: int, same_tool: bool = False) -> _Shown:
    """The blocked call behind ``rid``. Empty when there is none waiting: the
    command itself then says why."""
    from prismor.runtime import approvals_local as _appr
    try:
        rec = next((r for r in _appr.list_requests() if r["id"] == rid.strip().lower()), None)
    except PermissionError:
        rec = None
    if rec is None or rec.get("status") != "pending":
        return [], None
    call, evidence = str(rec.get("summary") or ""), str(rec.get("evidence") or "")
    whole = bool(rec.get("whole_command"))
    lines = [f"  Agent:   {_one_line(rec.get('agent') or '?')}" + (f" ({_one_line(rec['tool'])})" if rec.get("tool") else ""),
             f"  Folder:  {_one_line(rec.get('workspace') or '?')}",
             f"  Blocked: [{_one_line(rec.get('severity'))}] {_one_line(rec.get('title'))} (rule: {_one_line(rec.get('rule'))})",
             "  Allows:  this exact call, " + (f"every time for {_human_duration(for_seconds)}" if for_seconds else
                                             f"once, within {_appr.APPROVED_TTL // 60} minutes"),
             "  Command:" if whole else "  Call:"]
    if same_tool:
        lines[3:4] = [
            f"  Allows:  this call and every other {_one_line(rec.get('tool') or 'call')} call by this agent",
            f"           in this session for {_human_duration(for_seconds)}, whatever the text in it says.",
            "  Not:     another recipient, id, address or setting; text copied from a page; anything another",
            "           rule stops. The others end as soon as the agent reads anything else.",
        ]
        if (rec.get("same_tool") or {}).get("private"):
            lines.insert(7, "  Note:    this session has read secret or private data. Later calls could carry it.")
    lines += _quoted(call or "(not saved)")
    if not whole:
        lines.append(f"  Cut at {len(call)} characters. The rest is not shown." if len(call) >= _appr._SUMMARY_MAX else
                     "  This may not be the whole call: for a file write, Prismor saves the path, not the new text.")
    if evidence and evidence.rstrip(".") not in call:  # long evidence ends in "..."
        lines += ["  Matched:"] + _quoted(evidence)
    # The job's key changes when the agent reads something: then what was shown
    # here is no longer what the approval would cover.
    return lines, (rec["id"], (rec.get("same_tool") or {}).get("key") if same_tool else None)


def _human_duration(seconds: int) -> str:
    parts = [f"{n}{u}" for n, u in ((seconds // 3600, "h"), (seconds % 3600 // 60, "m"), (seconds % 60, "s")) if n]
    return " ".join(parts)


def _skill_shown(workspace: Path, path: Path) -> _Shown:
    from prismor.runtime import skills_audit as sk
    old = sk._load_baseline(workspace).get(str(path)) or {}
    now = (sk._sha256(path), sk._tree_sha256(path))
    # Same comparison as audit_skills: the hash before line endings were
    # normalised still counts, and an old record may lack the folder's hash.
    same = (old.get("sha256") in (now[0], sk._sha256(path, False))
            and old.get("tree_sha256", now[1]) in (now[1], sk._tree_sha256(path, False)))
    # Prismor records a skill when it first sees it; that is not a review.
    status = ("not reviewed before" if not old.get("approved") else
              "same as the version you reviewed" if same else "changed since you reviewed it")
    return [f"  Skill:   {_one_line(path)}", f"  Status:  {status}",
            "  Covers:  this file and every other file in its folder"], now


def _memory_shown(workspace: Path, path: Path) -> _Shown:
    from prismor.runtime.memory_guard import compute_file_hash, load_trust_store
    full = path.resolve()
    old = (load_trust_store(workspace)["files"].get(str(full)) or {}).get("sha256")
    now = compute_file_hash(path)
    status = ("could not be read" if not now else "no version on record" if not old else
              "same as the version on record" if old in (now, compute_file_hash(path, False)) else
              "changed since the version on record")
    return [f"  File:    {_one_line(full)}", f"  Status:  {status}"], now


def _extensions_shown(workspace: Path, ref: str) -> _Shown:
    """Every extension ``ref`` matches, since approving accepts all of them."""
    from prismor.runtime import extensions as ext
    rows = ext._resolve(ext.sync(workspace), ref)
    lines: List[str] = []
    for r in rows:
        lines.append(f"  {_one_line(r['kind'])} {_one_line(r['name'])}  [{r['status']}]")
        for label, val in (("id", r["id"]), ("path", r.get("path")), ("from", r.get("origin")),
                           ("can", ", ".join(r.get("capabilities") or [])), ("hosts", ", ".join(r.get("hosts") or []))):
            if val:
                lines.append(f"    {label}: {_one_line(val)}")
        # json.dumps: a control character in the file must not hide text from the reviewer.
        lines += [f"    {_one_line(when)}: {_one_line(json.dumps(text))}" for when, text in r.get("commands") or ()]
    return lines, [(r["id"], r["sha256"]) for r in rows]


def _confirm_person(command: str, purpose: str, show: Optional[Callable[[], _Shown]] = None) -> str:
    from prismor.runtime.unlock import confirm_person
    return confirm_person(command, purpose, show)


def _confirm_public_share() -> str:
    """A person, not an agent, must make a session public."""
    return _confirm_person("prismor session share --public", "make this session public")


def _session_share_cmd(args, workspace: Path) -> int:
    """`prismor session share [SESSION] [--org] [--with a@x,b@y] [--public]`."""
    from prismor.runtime.enterprise import cli_login

    sid = getattr(args, "share_target", None)
    if not sid:
        latest = list_sessions(workspace, 1)
        if not latest:
            print("No session recorded in this workspace yet. Pass one: prismor session share <id>")
            return 1
        sid = latest[0]["sessionId"]
    access = "public" if args.public else ("org" if args.org else None)
    emails = [e.strip() for e in (args.share_with or "").split(",") if e.strip()]
    confirmed = _confirm_public_share() if access == "public" else None
    try:
        res = cli_login.share_session(sid, access=access, emails=emails, confirmed=confirmed)
    except RuntimeError as exc:
        print(f"session share: {exc}")
        return 1

    who = {"public": "anyone with the link (no sign-in)", "org": "anyone in your organization",
           "restricted": "you, org admins" + (" and " + ", ".join(res.get("people") or []) if res.get("people") else "")}
    print(f"Session {sid}")
    print(f"  Link:    {res['url']}")
    print(f"  Access:  {who.get(res.get('access'), res.get('access'))}")
    print(f"  Paste into any agent:  {res['command']}")
    if res.get("access") == "public":
        print("  This session's prompts and commands are now visible to anyone with the link.")
        print("  Turn it off from the session's Share dialog in the console.")
    return 0


def _warn_unscrubbable(name: str, value: str) -> None:
    """Cloak masks a raw value only when it is distinctive enough (L5)."""
    from prismor.runtime.cloaking.runtime import is_scrubbable_secret
    if not is_scrubbable_secret(value):
        sys.stderr.write(
            f"warning: @@SECRET:{name}@@ is too short or simple to be scrubbed: Prismor will NOT mask "
            "its raw value in tool output, block reads of it, or stop a push or upload that contains "
            "it. Use 16+ characters, or 8+ with a "
            "digit, symbol or mixed case. A bare URL (scheme://host[:port]) is config, not a "
            "secret, and is never masked: register only the credential part.\n")


def _check_hosts_change(name: str, hosts: List[str]) -> None:
    """Changing the hosts of an already-bound secret is a person's call.

    Binding an unbound secret only narrows where it can go, so anyone may.
    Widening or removing a binding would undo it, so it needs a terminal: an
    agent's tool call has none (stderr is a pipe), and the default policy also
    refuses `prismor cloak hosts NAME ...` from an agent. ponytail: a
    terminal check, not an unlock password; `script` can fake one.
    """
    from prismor.runtime.cloaking import bindings
    from prismor.runtime.cloaking.secrets_store import secrets_dir
    try:
        current = bindings.load(secrets_dir()).get(name)
    except (OSError, ValueError):
        current = None
    if current and set(hosts) != set(current) and not sys.stderr.isatty():
        sys.stderr.write(f"error: @@SECRET:{name}@@ is bound to {', '.join(current)}. Changing that "
                         "needs a terminal: run it yourself, not through an agent.\n")
        raise SystemExit(1)


def _save_hosts(name: str, hosts: Optional[List[str]]) -> None:
    if not hosts:
        return
    from prismor.runtime.cloaking import bindings
    from prismor.runtime.cloaking.secrets_store import secrets_dir
    bindings.save(secrets_dir(), name, hosts)
    print(f"  Only sent to: {', '.join(sorted(set(bindings.normalize_host(h) for h in hosts)))}")


def _approvals_cmd(args: Any) -> int:
    """`prismor approvals [list|approve <id>|deny <id>]` - see approvals_local.py."""
    from prismor.runtime import approvals_local as _appr
    import datetime as _dt

    if args.action == "list":
        try:
            recs = _appr.list_requests(include_done=args.all)
        except PermissionError:
            print(f"Cannot read approval store {_appr.path()} (permission denied).", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(recs, indent=2))
            return 0
        if not recs:
            print("Nothing waiting for approval.")
            return 0
        for r in recs:
            when = _dt.datetime.fromtimestamp(float(r.get("created", 0))).strftime("%H:%M")
            print(safe_text(f"{r['id']}  {r['status']:<8} {when}  {r.get('agent', '')}  "
                  f"[{r.get('severity', '')}] {r.get('title', '')} (rule: {r.get('rule', '')})"))
            if r.get("summary"):
                print(f"        {safe_text(r['summary'][:160])}")
        pending = [r for r in recs if r["status"] == "pending"]
        if pending:
            print(f"\nApprove one: {_appr.approve_command(pending[0]['id'])}")
        return 0

    if args.action == "stats":
        try:
            s = _appr.stats(_parse_since(args.since))
        except PermissionError:
            print(f"Cannot read approval store {_appr.path()} (permission denied).", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(s, indent=2))
            return 0
        print(f"{s['total']} requests   expired unanswered: {s['expired_share']:.0%}   "
              f"median time to decide: {s['median_minutes_to_decide'] if s['median_minutes_to_decide'] is not None else '-'} min")
        for label, key in (("Status", "by_status"), ("Rule", "by_rule"), ("Agent", "by_agent")):
            print(f"\n{label}:")
            for k, v in list(s[key].items())[:10]:
                print(safe_text(f"  {v:>5}  {k or '-'}"))
        return 0

    if not args.id:
        print(mark("ask", f"Usage: prismor approvals {args.action} <id>   (ids: prismor approvals)", sys.stderr),
              file=sys.stderr)
        return 2
    for_s = 0
    if getattr(args, "for_", None):
        if args.action != "approve":
            print(mark("err", "--for only goes with approve.", sys.stderr), file=sys.stderr)
            return 2
        from prismor.runtime.pause import parse_duration as _parse_duration
        try:
            for_s = _parse_duration(args.for_)
        except ValueError:
            print(mark("err", f"Could not read duration {args.for_!r}. Use e.g. 30m, 2h, 8h.", sys.stderr),
                  file=sys.stderr)
            return 2
        if for_s > _appr.MAX_GRANT:
            print(mark("err", f"--for is at most {_appr.MAX_GRANT // 3600}h.", sys.stderr), file=sys.stderr)
            return 2
    same_tool = bool(getattr(args, "same_tool", False))
    if same_tool:
        from prismor.runtime.same_tool import MAX_SECONDS as _job_max
        rec = next((r for r in _appr.list_requests() if r["id"] == args.id.strip().lower()), {})
        problem = ("--same-tool goes with: approve <id> --for 30m" if args.action != "approve" or not for_s else
                   f"--same-tool lasts at most {_job_max // 3600}h." if for_s > _job_max else
                   f"Request {args.id} can only be approved for that exact call: leave out --same-tool."
                   if not rec.get("same_tool") else "")
        if problem:
            print(mark("err", safe_text(problem), sys.stderr), file=sys.stderr)
            return 2
    if args.action == "approve":
        # Without a password this command can't go on, and on a machine whose
        # account has none either, one can't be set. Name the way that works.
        from prismor.runtime import unlock as _unlock
        saved = None if _unlock.is_configured() else _appr.saved_command(args.id)
        if saved:
            print("To let this exact command run for 30 minutes without a password:\n  "
                  f"{_appr.allow_command(saved['rule'], args.id)} --expires 30m --yes\n", file=sys.stderr)
        # Still holds inside an unlock window, where the self-edit rule is lifted.
        _confirm_person(f"prismor approvals approve {args.id}", "approve a blocked call",
                        show=lambda: _approval_shown(args.id, for_s, same_tool))
    try:
        rec = _appr.decide(args.id, approve=args.action == "approve", for_seconds=for_s, same_tool=same_tool)
    except PermissionError:
        print(mark("err", f"Cannot update approval store {_appr.path()} (permission denied).", sys.stderr),
              file=sys.stderr)
        return 1
    if rec is None:
        print(
            mark("ask", f"No approval request {args.id!r} in {_appr.path()}. "
                 "See: prismor approvals --all", sys.stderr),
            file=sys.stderr,
        )
        return 1
    if not rec.get("changed", True) or rec.get("decided_at") is None or rec["status"] not in ("approved", "denied"):
        print(mark("warn", f"{rec['id']} is already {rec['status']}.", sys.stderr), file=sys.stderr)
        return 1
    agent = safe_text(rec.get("agent") or "the agent")
    approved = rec["status"] == "approved"
    until = ""
    if rec.get("window"):
        until = _dt.datetime.fromtimestamp(float(rec["valid_until"])).strftime("%H:%M")
    verb = f"Approved until {until}" if until else ("Approved once" if approved else "Denied")
    print(mark("ok" if approved else "err", f"{verb}: "
               + safe_text(f"[{rec.get('severity')}] {rec.get('title')}")))
    if rec.get("summary") and not approved:  # an approval showed it in full, above the password
        print(f"  {safe_text(rec['summary'][:200])}")
    if rec["status"] == "denied":
        print(f"It stays blocked. {agent} was already told no; nothing else to do.")
    elif rec.get("was_waiting"):
        print(_color(f"{agent} was holding this call open - it continues now. Nothing to retry.", _GREEN))
        if until:
            print(f"The same call runs again without asking until {until}.")
    elif rec.get("tool_window"):
        print(f"Tell {agent} to retry. Its other calls to this tool run too until {until}, "
              "or until it reads anything else.")
    elif until:
        print(f"Tell {agent} to retry. The same call runs without asking until {until}; "
              "anything different still stops.")
    else:
        mins = _appr.APPROVED_TTL // 60
        if rec.get("rule") == "injection-gating":
            print("When that call runs, the rest of the session is unlocked too, "
                  "until something new is flagged.")
        print(f"{agent} is not waiting on it, so Prismor cannot resume it for you. Go back to "
              f"{agent} and tell it to retry - the same call runs once within {mins} minutes.")
    return 0


def _unlock_cmd(args, workspace: Path) -> int:
    """`prismor unlock` / `prismor lock` — the password-gated self-edit window."""
    import getpass
    from prismor.runtime import unlock as _unlock

    if args.command == "lock":
        if _unlock.close_window():
            print("Locked — the agent can no longer edit Prismor's policy.")
        else:
            print("Already locked.")
        return 0

    if getattr(args, "status", False):
        if not _unlock.is_configured():
            print("No unlock password is set.  Set one with: prismor unlock --set-password")
            return 0
        if _unlock.org_self_edit_disabled():
            print("Self-edit is disabled for this device by your organization.")
            return 0
        left = _unlock.remaining_seconds(workspace)
        if left:
            print(f"Unlocked — {left}s left.  Close it early with: prismor lock")
        else:
            print(f"Locked  (method: {_unlock.method()}).  Open a window with: prismor unlock")
        print(_unlock_hardening_line())
        return 0

    # Every path below needs a person at the keyboard. Refuse rather than fall
    # back to an env var: an env var an agent can set is not a password.
    if not sys.stdin.isatty():
        print("prismor unlock needs a terminal — run it yourself, not through an agent.")
        return 1

    if getattr(args, "forget", False):
        # Removing it lets anyone set a new one, so it takes the current
        # password, or this computer's when the current one is forgotten.
        if not _unlock.is_configured():
            print("No unlock password was set.")
            return 0
        pw = getpass.getpass("Prismor password (or this computer's password if you forgot it): ")
        if not (_unlock.verify(pw)[0] or _unlock.verify_account_password(pw)[0]):
            print("Neither password matched. Nothing changed.")
            return 1
        _unlock.clear_password()
        print("Unlock password removed. Prismor's own policy can now only be edited by hand.")
        return 0

    if getattr(args, "reset_password", False):
        if not _unlock.account_check_available():
            print("This computer's password can't be checked here. Use: prismor unlock --forget, then --set-password")
            return 1
        account = getpass.getpass("This computer's password (the one sudo asks for): ")
        first = getpass.getpass("New Prismor unlock password: ")
        if first != getpass.getpass("Repeat it: "):
            print("Those did not match. Nothing changed.")
            return 1
        try:
            _unlock.reset_password(first, account)
        except (PermissionError, ValueError) as exc:
            print(f"{exc} Nothing changed.")
            return 1
        print("Reset.")
        if _unlock.anchored_public_key() is not None:
            print("Your unlock key is anchored; updating the anchor (sudo or UAC will ask)...")
            return 0 if _do_harden(first) else 1
        return 0

    if getattr(args, "set_password", False):
        system = bool(getattr(args, "system_password", False))
        # Changing an existing credential is proven by the old password, which
        # set_password() re-checks — the function refuses otherwise, so an agent
        # that reaches it some other way can't silently replace the credential.
        current = None
        if _unlock.is_configured():
            # Check the current password before asking for a new one, and say
            # so when a lockout is why it can't be checked.
            wait = _unlock.lockout_remaining()
            if wait:
                print(f"Too many failed attempts — try again in {wait}s. Nothing changed.")
                return 1
            current = getpass.getpass("Current Prismor unlock password: ")
            ok_cur, msg_cur = _unlock.verify(current)
            if not ok_cur:
                print(f"{msg_cur} Nothing changed.  Forgot it? prismor unlock --reset-password")
                return 1
        elif _unlock.account_check_available() and not system:
            # A first password proves nothing on its own: an agent that sets
            # one first could approve its own blocks with it.
            ok_acc, msg_acc = _unlock.verify_account_password(
                getpass.getpass("This computer's password (the one sudo asks for): "))
            if not ok_acc:
                print(f"{msg_acc} Nothing changed.")
                return 1
        try:
            if system:
                print("Unlock will ask for your operating system account password.")
                probe = getpass.getpass("Confirm your system password: ")
                if not _unlock._verify_system_password(probe):
                    print("That password did not verify against your system account. Nothing changed.")
                    return 1
                first = probe  # seeds the signing key; never stored
                _unlock.set_password(probe, current=current, system=True)
            else:
                print("This password lets the agent edit Prismor's policy for a few minutes at a time.")
                print("Use something other than your login password.")
                first = getpass.getpass("New Prismor unlock password: ")
                if len(first) < 8:
                    print("Too short — use at least 8 characters. Nothing changed.")
                    return 1
                second = getpass.getpass("Repeat it: ")
                if first != second:
                    print("Those did not match. Nothing changed.")
                    return 1
                _unlock.set_password(first, current=current)
        except PermissionError as exc:
            print(str(exc))
            return 1
        print(f"Set. Open a window with: prismor unlock  (default {_unlock.DEFAULT_WINDOW_SECONDS // 60}m)")
        if _unlock.anchored_public_key() is not None:
            # The old key is anchored, so every password check fails until the
            # new one is. Re-anchor now, while the password is in hand.
            print("Your unlock key is anchored; updating the anchor (sudo or UAC will ask)...")
            return 0 if _do_harden(first) else 1
        _offer_harden(first)
        return 0

    if getattr(args, "harden", False):
        if not _unlock.is_configured():
            print("Set a password first: prismor unlock --set-password")
            return 1
        # harden() checks the password against the credential itself (not the
        # anchor), so this also repairs a stale anchor.
        return 0 if _do_harden(getpass.getpass("Prismor unlock password: ")) else 1

    if not _unlock.is_configured():
        print("No unlock password is set, so the agent cannot edit Prismor's policy at all.")
        print("Set one with:  prismor unlock --set-password")
        return 1

    if _unlock.org_self_edit_disabled():
        print("Your organization has disabled agent self-edit on this device.")
        print('To change a rule, ask an admin: prismor exempt request --reason "<why>"')
        return 1

    wait = _unlock.lockout_remaining()
    if wait:
        print(f"Too many failed attempts — try again in {wait}s.")
        return 1

    duration = None
    if getattr(args, "duration", None):
        from prismor.runtime import pause as _pause
        try:
            duration = _pause.parse_duration(args.duration)
        except ValueError:
            print(f"Could not read duration '{args.duration}'. Use e.g. 5m.")
            return 2

    password = getpass.getpass("Prismor unlock password: ")
    ok, msg = _unlock.verify(password)
    if not ok:
        print(msg)
        return 1
    _unlock.ensure_signing_key(password)

    by = ""
    try:
        from prismor.runtime.enterprise import identity as _identity
        ident = _identity.load_identity() or {}
        by = ident.get("user_id") or ident.get("label") or ""
    except Exception:
        pass

    rec = _unlock.open_window(password=password, duration_seconds=duration, workspace=workspace, by=by)
    left = _unlock.remaining_seconds(workspace)
    print(f"Unlocked for {left}s — the agent may edit policy in {workspace} until {rec['until']}.")
    print("Close it early with: prismor lock")
    _offer_harden(password)
    return 0


def _unlock_hardening_line() -> str:
    from prismor.runtime import unlock as _unlock
    if _unlock.anchor_path() is None:
        return "Hardening: not available on this platform."
    anchored = _unlock.anchored_public_key()
    if anchored is None:
        return "Hardening: off. An agent running as you could replace the password. Turn on: prismor unlock --harden"
    if anchored == _unlock._UNTRUSTED_ANCHOR:
        return f"Hardening: anchor at {_unlock.anchor_path()} is not root- or admin-only, so every unlock is refused. Re-run: prismor unlock --harden"
    if not _unlock.sudo_needs_password():
        if sys.platform == "win32":
            return ("Hardening: on, but this shell is elevated or UAC elevates without asking, so an agent could "
                    "re-anchor. Run agents unelevated, with UAC prompting, to make it hold.")
        return "Hardening: on, but sudo here needs no password, so an agent could re-anchor. Require a sudo password to make it hold."
    return f"Hardening: on (key anchored at {_unlock.anchor_path()})."


def _do_harden(password: str) -> bool:
    from prismor.runtime import unlock as _unlock
    ok, msg = _unlock.harden(password)
    if not ok:
        print(msg)
        return False
    how = "UAC elevation" if sys.platform == "win32" else "sudo"
    print(f"Hardened. Your unlock key is anchored at {msg}; changing the password now needs {how}.")
    if not _unlock.sudo_needs_password():
        print(f"Note: {how} here needs no password or prompt, so an agent could re-anchor too.")
    return True


def _offer_harden(password: str) -> None:
    """Ask once, while the password is in hand, whether to anchor the key."""
    from prismor.runtime import unlock as _unlock
    if (_unlock.anchor_path() is None or _unlock.anchored_public_key() is not None
            or not sys.stdin.isatty() or _unlock.harden_offered()):
        return
    _unlock.mark_harden_offered()
    print()
    print("Harden unlock? An agent running as you can't read your password, but it could replace it.")
    print("Anchoring the key under root or Administrators (one sudo or UAC prompt, now) stops that. Daily `prismor unlock` stays the same.")
    try:
        answer = input("Harden now? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer in ("y", "yes"):
        _do_harden(password)
    else:
        print("Skipped. Turn it on any time: prismor unlock --harden")


def _allow_cmd(args, workspace: Path) -> int:
    """`prismor allow` — write a policy exception, narrowest rung by default."""
    from prismor.runtime import allow as _allow

    if getattr(args, "list_allows", False):
        entries = _allow.list_allows(workspace)
        if not entries:
            print("No exceptions in this workspace.")
            return 0
        print(f"Exceptions in {_allow.policy_path(workspace)}:\n")
        for e in entries:
            expiry = f"  (expires {e['expires']})" if e.get("expires") else ""
            print(f"  {e['id']}{expiry}")
            print(f"    rules:    {', '.join(e.get('rule_ids') or [])}")
            print(f"    patterns: {', '.join(e.get('patterns') or [])}")
            if e.get("reason"):
                print(f"    reason:   {e['reason']}")
        print("\nRemove one with: prismor allow --undo <id>")
        return 0

    if getattr(args, "undo", None):
        if _allow.undo(workspace, args.undo):
            print(f"Removed {args.undo}.")
            return 0
        print(f"No exception matching '{args.undo}' — try an entry id or one of its "
              "patterns. See: prismor allow --list")
        return 1

    rule_id = (getattr(args, "rule_id", None) or "").strip()
    if not rule_id:
        print("Which rule? The block message names it, e.g:")
        print("  prismor allow secret-exfiltration --pattern '<literal>'")
        print("  prismor allow --list")
        return 2

    if args.off:
        scope = "off"
    elif args.observe:
        scope = "observe"
    else:
        scope = "pattern"

    engine = PolicyEngine(workspace=workspace)
    refusal = _allow.check_allowed(
        rule_id,
        scope=scope,
        workspace=workspace,
        confirmed=bool(args.yes),
        explicit_selection=bool(getattr(engine, "explicit_selection", False)),
    )
    if refusal:
        print(refusal)
        return 1

    if scope == "observe":
        _allow.set_rule_mode(workspace, rule_id, "observe")
        print(f"{rule_id} will report but not block in this workspace.")
        return 0

    if scope == "off":
        _allow.set_rule_enabled(workspace, rule_id, False)
        print(f"{rule_id} is off in this workspace — it will not be reported either.")
        return 0

    pattern = args.pattern
    _whole_call = rule_id.startswith(("tag-rule:", "tool-contract:"))
    call_id = getattr(args, "call", None)
    if call_id:
        if pattern:
            print("Use --call or --pattern, not both.")
            return 2
        from prismor.runtime.approvals_local import saved_command
        saved = saved_command(call_id)
        if saved is None:
            print(f"No saved command for request '{call_id}': it is unknown, too long to keep "
                  "whole, or not a shell command. See: prismor approvals list")
            return 1
        command = saved["summary"]
        from prismor.runtime.cloaking.runtime import scrub_text
        from prismor.runtime.store import mask_secret_patterns
        if mask_secret_patterns(scrub_text(command)) != command:
            # policy.yaml is a file people commit.
            print("This command contains a secret, so it is not written to the policy file. "
                  f"Allow it once instead:  prismor approvals approve {call_id}")
            return 1
        pattern = command if _whole_call else re.escape(command.strip())
    if _whole_call:
        if not pattern:
            print("Tag-rule and tool-contract exceptions require --pattern with the complete command or call arguments.")
            return 2
        try:
            call = json.loads(pattern)
        except (ValueError, TypeError):
            call = None
        if isinstance(call, dict) and set(call) == {"tool", "arguments"}:
            pattern = json.dumps(call, sort_keys=True)
        # A human approves literal input, not a regex inferred from tag-history
        # evidence. Shell metacharacters must not widen the exception.
        pattern = re.escape(pattern)
    if not pattern:
        # Fill in from the block that just happened, so the user does not have
        # to retype the command that failed.
        evidence = _allow.last_evidence_for_rule(workspace, rule_id)
        pattern = _allow.literal_pattern(evidence or "")
        if not pattern:
            print(f"No recent {rule_id} block to copy a pattern from.")
            print(f"Say what to allow:  prismor allow {rule_id} --pattern '<literal>'")
            return 2
        print(f"Using the last {rule_id} block as the pattern:  {pattern}")

    expires_seconds = None
    if getattr(args, "expires", None):
        expires_seconds = _allow.parse_duration(args.expires)
        if expires_seconds is None:
            print(f"Could not read --expires '{args.expires}'. Use 30m, 2h or 7d.")
            return 2

    try:
        entry = _allow.add_allowlist(
            workspace, rule_id, pattern,
            reason=getattr(args, "reason", "") or "",
            expires_seconds=expires_seconds,
        )
    except OverflowError:
        print(f"--expires '{args.expires}' is too long. Use 30m, 2h or 7d.")
        return 2
    window = f" until {entry['expires']}" if entry.get("expires") else ""
    print(f"Added {entry['id']}{window} — {rule_id} will not block what matches:")
    if call_id:
        from prismor.runtime.tui_format import safe_text
        print("  " + safe_text(command).replace("\n", "\n  "))
    else:
        print(f"  {pattern}")
    from prismor.runtime.policy_engine import _floor_rule
    if not call_id and _floor_rule(rule_id, next((r for r in engine.rules if r.id == rule_id), None)):
        print("This is a floor rule, so the pattern counts only if it is the whole command or the "
              "whole script line. Part of one is ignored.")
    if _whole_call:
        print("\nRetry the approved call in the same session. Other policy rules still apply.")
    else:
        print("\nCheck it:   prismor check '<your command>'")
    print(f"Undo it:    prismor allow --undo {entry['id']}")
    return 0


def _policy_show(workspace: Path) -> None:
    """Show all active rules after merging defaults + project overrides."""
    engine = PolicyEngine(workspace=workspace)
    print(f"Active rules: {len(engine.rules)}")
    print(f"Allowlists:   {len(engine.allowlists)}")
    print()

    override_path = workspace / ".prismor" / "policy.yaml"
    if override_path.exists():
        print(f"Project policy: {override_path}")
    else:
        print(f"Project policy: (none — using defaults only)")
    print()
    # Precedence, lowest first. A later layer wins on settings; packs and
    # local layers can never weaken the floor, and the org layer is applied last.
    print("Layers (lowest to highest): built-in defaults -> policy packs (add/tighten only)"
          " -> user/system -> project -> org (signed) -> repo exemption")
    if engine.packs_loaded or engine.pack_errors:
        print(f"Policy packs: {', '.join(engine.packs_loaded) or '(none loaded)'}")
        for err in engine.pack_errors:
            print(_color(f"  warning: {err}", _YELLOW))
    print()

    if engine.mcp_tool_repeat_limits or engine.mcp_tool_repeat_limits_error:
        print(f"MCP identical-call limits ({engine.mcp_tool_repeat_limits_source}, per session, rolling 60s):")
        for server, tools in sorted(engine.mcp_tool_repeat_limits.items()):
            for tool, limit in sorted(tools.items()):
                print(f"  {server}/{tool}: {limit}")
        if engine.mcp_tool_repeat_limits_error:
            print(f"  Error: {engine.mcp_tool_repeat_limits_error}")
        print()

    if engine.mcp_session_tool_limit is not None or engine.mcp_session_tool_limit_error:
        print(f"MCP distinct-tool limit ({engine.mcp_session_tool_limit_source}, per gateway session): "
              f"{engine.mcp_session_tool_limit}")
        if engine.mcp_session_tool_limit_error:
            print(f"  Error: {engine.mcp_session_tool_limit_error}")
        print()

    for rule in sorted(engine.rules, key=lambda r: SEVERITY_WEIGHT.get(r.severity, 0), reverse=True):
        sev = rule.severity
        color = _RED if sev == "CRITICAL" else _YELLOW if sev == "HIGH" else _DIM
        print(f"  {_color(f'[{sev}]', color)} {rule.id}: {rule.title}  ({rule.action})")

    if engine.allowlists:
        print()
        print("Allowlists:")
        for al in engine.allowlists:
            targets = ", ".join(al.rule_ids) if "*" not in al.rule_ids else "all rules"
            print(f"  {al.id}: {targets}" + (f"  — {al.reason}" if al.reason else ""))


def _policy_pack(args) -> int:
    """`prismor policy pack {add|list|update|remove|show}`. Agents reach these
    only inside an unlock window (prismor-self-edit)."""
    from prismor.runtime import policy_packs as pp
    cmd = getattr(args, "pack_command", None)
    lock = pp.read_lock()["packs"]
    try:
        if cmd == "add":
            p = pp.prepare(args.spec, subdir=args.path, key_path=args.key,
                           require_signature=args.require_signature)
            if p["name"] in lock:
                sys.stderr.write(f"error: pack '{p['name']}' is installed; use `prismor policy pack update {p['name']}`\n")
                return 1
            e = pp.commit(p)
            print(f"Added pack {e['name']} {e['version']} from {e['repo']}@{e['sha'][:12]}"
                  f" ({len(p['rule_ids'])} rules, {'signed' if e['signed'] else 'unsigned'})")
            return 0
        if cmd == "list":
            if not lock:
                print("No policy packs installed.")
            _, errors = pp.load_all()
            for name, e in sorted(lock.items()):
                bad = any(f"'{name}'" in err for err in errors)
                state = "TAMPERED" if bad else ("signed" if e.get("signed") else "unsigned")
                print(f"  {name} {e.get('version')}  {e.get('repo')}@{str(e.get('sha'))[:12]}  [{state}]")
            return 0
        if cmd == "show":
            e = lock.get(args.name)
            if e is None:
                sys.stderr.write(f"error: no pack named '{args.name}'\n")
                return 1
            for k in ("repo", "ref", "path", "sha", "version", "description", "fetched_at", "signed"):
                print(f"{k + ':':13}{e.get(k)}")
            print("files:")
            for f, h in sorted((e.get("files") or {}).items()):
                print(f"  {h}  {f}")
            print("rules:        " + (", ".join(pp.rule_ids(args.name)) or "(none loadable)"))
            return 0
        if cmd == "remove":
            if not pp.remove(args.name):
                sys.stderr.write(f"error: no pack named '{args.name}'\n")
                return 1
            print(f"Removed pack {args.name}")
            return 0
        if cmd == "update":
            names = [args.name] if args.name else sorted(lock)
            for name in names:
                e = lock.get(name)
                if e is None:
                    sys.stderr.write(f"error: no pack named '{name}'\n")
                    return 1
                spec = e["repo"] + (f"@{e['ref']}" if e.get("ref") else "")
                p = pp.prepare(spec, subdir=e.get("path") or "", pinned_key=e.get("key_pem"),
                               require_signature=bool(e.get("require_signature")))
                if p["name"] != name:
                    sys.stderr.write(f"error: {spec} now ships pack '{p['name']}', not '{name}'\n")
                    return 1
                old, new = set(pp.rule_ids(name)), set(p["rule_ids"])
                print(f"{name}: {str(e['sha'])[:12]} -> {p['sha'][:12]}")
                for rid in sorted(new - old):
                    print(f"  + {rid}")
                for rid in sorted(old - new):
                    print(f"  - {rid}")
                if p["sha"] == e["sha"] and old == new:
                    print("  (up to date)")
                    continue
                if not args.yes:
                    try:
                        answer = input("Apply? [y/N] ")
                    except EOFError:
                        answer = ""
                    if answer.strip().lower() not in ("y", "yes"):
                        print("  skipped")
                        continue
                pp.commit(p)
                print("  applied")
            return 0
    except (pp.PackError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    sys.stderr.write("Usage: prismor policy pack {add|list|update|remove|show}\n")
    return 2


def _policy_export(workspace: Path, output: Optional[str] = None) -> None:
    """Write the effective merged policy as JSON, for non-Python consumers.

    Sorted keys and a trailing newline so the output can be committed and
    diffed: a policy change should show up as a reviewable diff, not as a
    reshuffle of an unordered dict.
    """
    from prismor.runtime.policy_engine import export_effective_policy

    text = json.dumps(
        export_effective_policy(PolicyEngine(workspace=workspace)),
        indent=2, sort_keys=True,
    ) + "\n"
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"Wrote {path}", file=sys.stderr)
        return
    sys.stdout.write(text)


def _policy_edit(workspace: Path) -> None:
    """Interactive rule toggle for the current workspace."""
    import tty
    import termios
    import atexit as _atexit

    engine = PolicyEngine(workspace=workspace)

    # Load existing project overrides to know what's already disabled
    override_path = workspace / ".prismor" / "policy.yaml"
    disabled_ids: set = set()
    if override_path.exists():
        try:
            from prismor.runtime.policy_engine import _load_yaml
            data = _load_yaml(override_path)
            if data:
                for r in data.get("rules", []):
                    if not r.get("enabled", True):
                        disabled_ids.add(r["id"])
        except Exception:
            pass

    # Build rule list from default policy (all rules, including disabled)
    default_path = Path(__file__).resolve().parent / "default_policy.yaml"
    all_rules = []
    try:
        from prismor.runtime.policy_engine import _load_yaml
        data = _load_yaml(default_path)
        if data:
            for r in data.get("rules", []):
                all_rules.append({
                    "id": r["id"],
                    "severity": r["severity"],
                    "title": r.get("title", r["id"]),
                    "on": r["id"] not in disabled_ids,
                })
    except Exception:
        pass

    if not all_rules:
        print("Could not load rules from default policy.")
        return

    # Terminal setup
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)

    def _restore():
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()

    _atexit.register(_restore)
    tty.setcbreak(fd)

    import select

    def _read_key():
        # Read at the raw fd level (unbuffered). Mixing select() with
        # sys.stdin.read() breaks here: read() buffers the rest of an escape
        # sequence in Python, so select() on the fd sees nothing and a lone ESC
        # is wrongly reported. os.read goes straight to the OS buffer.
        ch = os.read(fd, 1)
        if ch == b'\x1b':
            # Distinguish a bare ESC from an arrow/cursor sequence via a short
            # poll. Handle both CSI ("\x1b[") and SS3 ("\x1bO") cursor keys.
            r, _, _ = select.select([fd], [], [], 0.05)
            if not r:
                return '\x1b'
            ch2 = os.read(fd, 1)
            if ch2 in (b'[', b'O'):
                ch3 = os.read(fd, 1)
                return 'ESC[' + ch3.decode('latin-1', 'ignore')
            return '\x1b'
        try:
            return ch.decode('utf-8')
        except UnicodeDecodeError:
            return ''

    import shutil

    sel = 0          # index into the currently-visible (filtered) list
    top = 0          # first visible row of the scroll viewport
    query = ""       # active search filter
    searching = False  # True while typing a search query

    def _visible():
        if not query:
            return all_rules
        q = query.lower()
        return [r for r in all_rules if q in r["id"].lower() or q in r["title"].lower()]

    while True:
        term = shutil.get_terminal_size((100, 30))
        cols, rows = term.columns, term.lines
        vis = _visible()
        sel = 0 if not vis else max(0, min(sel, len(vis) - 1))

        # Viewport height = terminal rows minus fixed chrome (header + footer).
        view_h = max(3, rows - 10)
        if sel < top:
            top = sel
        elif sel >= top + view_h:
            top = sel - view_h + 1
        top = max(0, min(top, max(0, len(vis) - view_h)))

        n_on = sum(1 for r in all_rules if r["on"])
        buf = "\033[H\033[J\033[?25l"  # home, clear, hide cursor
        buf += f"\n  {_BOLD}PRISMOR{_NC}  policy edit"
        buf += f"   {_DIM}{n_on}/{len(all_rules)} enabled"
        if query:
            buf += f"  ·  filter {_CYAN}“{query}”{_NC}{_DIM} → {len(vis)}"
        buf += f"{_NC}\n"
        buf += f"  {_DIM}{'─' * min(max(cols - 4, 20), 80)}{_NC}\n"

        # top scroll indicator
        buf += (f"  {_DIM}↑ {top} more{_NC}\n" if top > 0 else "\n")

        # Title column starts after: 2 + arrow(2) + dot(1) + 2 + sev(10) + rid(28) + 1
        title_col = 46
        title_max = max(12, cols - title_col - 2)
        if not vis:
            buf += f"  {_DIM}— no rules match “{query}” —{_NC}\n"
        for idx in range(top, min(top + view_h, len(vis))):
            r = vis[idx]
            arrow = f"{_CYAN}▸ {_NC}" if idx == sel else "  "
            dot = f"{_GREEN}●{_NC}" if r["on"] else f"{_DIM}○{_NC}"
            sev = r["severity"]
            sev_c = _RED if sev == "CRITICAL" else _YELLOW if sev == "HIGH" else _DIM
            sev_s = f"{sev_c}{sev:<10}{_NC}"
            rid = f"{_BOLD}{r['id']:<28}{_NC}" if idx == sel else f"{r['id']:<28}"
            t = r["title"]
            if len(t) > title_max:
                t = t[:title_max - 1] + "…"
            buf += f"  {arrow}{dot}  {sev_s}{rid} {_DIM}{t}{_NC}\n"

        # bottom scroll indicator
        remaining = len(vis) - (top + view_h)
        buf += (f"  {_DIM}↓ {remaining} more{_NC}\n" if remaining > 0 else "\n")

        if searching:
            buf += f"  {_CYAN}{_BOLD}/{_NC}{query}{_BOLD}▏{_NC}   {_DIM}type to filter · enter apply · esc clear{_NC}\n"
        else:
            buf += f"  {_CYAN}{_BOLD}↑↓{_NC}{_DIM} move · {_NC}"
            buf += f"{_CYAN}{_BOLD}space{_NC}{_DIM} toggle · {_NC}"
            buf += f"{_CYAN}{_BOLD}/{_NC}{_DIM} search · {_NC}"
            buf += f"{_CYAN}{_BOLD}a{_NC}{_DIM}/{_NC}{_CYAN}{_BOLD}n{_NC}{_DIM} all/none · {_NC}"
            buf += f"{_CYAN}{_BOLD}enter{_NC}{_DIM} save · {_NC}"
            buf += f"{_CYAN}{_BOLD}q{_NC}{_DIM} cancel{_NC}\n"
        sys.stdout.write(buf)
        sys.stdout.flush()

        key = _read_key()

        if searching:
            # While searching: printable chars filter live; arrows still move.
            if key in ('\r', '\n'):
                searching = False
            elif key == '\x1b':            # bare ESC clears the filter
                searching = False; query = ""; sel = 0; top = 0
            elif key in ('\x7f', '\b'):
                query = query[:-1]; sel = 0; top = 0
            elif key == 'ESC[A':
                if vis: sel = (sel - 1) % len(vis)
            elif key == 'ESC[B':
                if vis: sel = (sel + 1) % len(vis)
            elif len(key) == 1 and key.isprintable():
                query += key; sel = 0; top = 0
            continue

        if key == 'ESC[A':
            if vis: sel = (sel - 1) % len(vis)
        elif key == 'ESC[B':
            if vis: sel = (sel + 1) % len(vis)
        elif key == 'ESC[H':            # Home
            sel = 0
        elif key == 'ESC[F':            # End
            sel = max(0, len(vis) - 1)
        elif key == ' ':
            if vis: vis[sel]["on"] = not vis[sel]["on"]
        elif key == '/':
            searching = True
        elif key in ('a', 'A'):         # all (within current filter)
            for r in vis: r["on"] = True
        elif key in ('n', 'N'):         # none (within current filter)
            for r in vis: r["on"] = False
        elif key in ('\r', '\n'):
            break  # save
        elif key in ('q', 'Q', '\x03'):
            _restore()
            sys.stdout.write("\033[H\033[J")
            print("  Cancelled — no changes made.")
            return

    _restore()
    sys.stdout.write("\033[H\033[J")

    # Write policy
    disabled = [r["id"] for r in all_rules if not r["on"]]
    policy_dir = workspace / ".prismor"
    policy_dir.mkdir(parents=True, exist_ok=True)
    policy_file = policy_dir / "policy.yaml"

    if disabled:
        lines = ['version: "1.0"\n\nrules:\n']
        for rid in disabled:
            lines.append(f"  - id: {rid}\n    enabled: false\n")
        lines.append("\nallowlists: []\n")
        policy_file.write_text("".join(lines), encoding="utf-8")
        n_on = sum(1 for r in all_rules if r["on"])
        print(f"  {_color('✓', _GREEN)} Saved to {policy_file}")
        print(f"  {n_on}/{len(all_rules)} rules enabled, {len(disabled)} disabled")
    else:
        # All enabled — remove override file if it exists (use defaults)
        if policy_file.exists():
            policy_file.write_text('version: "1.0"\n\nrules: []\n\nallowlists: []\n', encoding="utf-8")
        print(f"  {_color('✓', _GREEN)} All rules enabled (using defaults)")

    print(f"\n  Run {_color('prismor policy show', _CYAN)} to verify.")


# ── SARIF output ────────────────────────────────────────────────────────

def format_sarif(
    result: Dict[str, Any],
    workspace: Optional[Path] = None,
) -> Dict[str, Any]:
    """Format analysis results as SARIF 2.1.0 for GitHub Code Scanning.

    Populates rules[] from the full policy (not just triggered rules) so
    GitHub Code Scanning, VS Code SARIF viewer, and other consumers have
    complete rule metadata for severity, title, and category.
    """
    # Build rules[] from the loaded policy — gives consumers full context
    # even for rules that didn't trigger during this run.
    rule_index: Dict[str, int] = {}
    sarif_rules: List[Dict[str, Any]] = []
    try:
        from prismor.runtime.policy_engine import PolicyEngine
        engine = PolicyEngine(workspace=workspace)
        for rule in engine.rules:
            rule_index[rule.id] = len(sarif_rules)
            sarif_rules.append({
                "id": rule.id,
                "name": rule.id.replace("-", " ").replace("_", " ").title(),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": f"{rule.title} (category: {rule.category})"},
                "defaultConfiguration": {"level": _sarif_level(rule.severity)},
                "properties": {
                    "category": rule.category,
                    "severity": rule.severity,
                    "action": rule.action,
                },
                "helpUri": "https://github.com/PrismorSec/prismor/blob/main/docs/prismor-runtime.md",
            })
    except Exception:
        # Policy engine may be unavailable in some test environments.
        pass

    sarif_results: List[Dict[str, Any]] = []
    for finding in result.get("findings", []):
        rule_id = finding.get("ruleId") or finding.get("category", "unknown")
        # Fallback: synthesize a rule descriptor if a finding references a
        # rule that isn't in the policy (e.g. dynamic egress-allowlist rule).
        if rule_id not in rule_index:
            rule_index[rule_id] = len(sarif_rules)
            sarif_rules.append({
                "id": rule_id,
                "name": rule_id.replace("-", " ").replace("_", " ").title(),
                "shortDescription": {"text": finding.get("title", rule_id)},
                "defaultConfiguration": {
                    "level": _sarif_level(finding.get("severity", "MEDIUM")),
                },
            })

        sarif_results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": _sarif_level(finding.get("severity", "MEDIUM")),
            "message": {
                "text": f"{finding.get('title', '')}. Evidence: {finding.get('evidence', 'N/A')}",
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Prismor",
                    "version": __version__,
                    "informationUri": "https://github.com/PrismorSec/prismor",
                    "rules": sarif_rules,
                },
            },
            "results": sarif_results,
        }],
    }


def _sarif_level(severity: str) -> str:
    return {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}.get(severity, "warning")


def _parse_since(raw: str) -> Optional[float]:
    """`30d` -> 30.0, `12h` -> 0.5, `all`/`0` -> None (no window)."""
    text = str(raw or "").strip().lower()
    if not text or text in ("all", "0", "none"):
        return None
    unit, value = text[-1], text[:-1]
    multipliers = {"d": 1.0, "w": 7.0, "h": 1.0 / 24.0}
    if unit in multipliers:
        try:
            return float(value) * multipliers[unit]
        except ValueError:
            raise SystemExit(f"invalid --since value: {raw!r} (try 30d, 12w, all)")
    try:
        return float(text)
    except ValueError:
        raise SystemExit(f"invalid --since value: {raw!r} (try 30d, 12w, all)")


def _offer_transcript_backfill(
    *,
    workspace: Path,
    repo_root: Path,
    choice: Optional[bool],
    interactive: bool,
) -> None:
    """After setup, offer to reconstruct what the agents already did.

    Freshly installed hooks see nothing until the user's next session, so the
    dashboard opens empty and there is no basis yet for deciding whether to
    move a rule to enforce. The transcripts that answer both questions are
    already on disk. This is the one moment the offer is worth making
    unprompted, so it is made here and nowhere else.

    `choice` is the explicit `--backfill/--no-backfill` decision (None when the
    user did not say). Declining is remembered only for this run — the hint
    below is how it stays discoverable afterwards.
    """
    if choice is False:
        return

    hint = "  Reconstruct it later with: prismor analyze-history\n"

    try:
        from prismor.runtime.transcripts.driver import SweepOptions, pending
    except Exception:
        return

    options = SweepOptions(
        workspace=workspace,
        repo_root=repo_root,
        since_days=30.0,
        max_events=50_000,
        persist=True,
    )
    # Only ask when there is genuinely something to read. Discovery stats
    # files without opening them, so this is cheap even on a large history.
    try:
        todo = pending(options)
    except Exception:
        return
    if not todo:
        return

    if choice is None:
        if not interactive or not sys.stdin.isatty():
            print("\n[prismor] Past agent activity was found on this machine.")
            print(hint)
            return
        print("\n[prismor] Past agent activity was found on this machine.")
        print("  Replaying it shows what your policy would have blocked, and")
        print("  populates the dashboard with real history instead of an empty page.")
        print(f"  {_sweep_summary(todo, options.max_events)}.")
        try:
            answer = input("  Reconstruct it now? [Y/n] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            print(hint)
            return
        if answer in {"n", "no"}:
            print(hint)
            return

    from prismor.runtime.transcripts.report import format_report

    result = _run_sweep(options, todo)
    print(format_report(result, since_label="last 30d"))


def _sweep_summary(todo, max_events: int) -> str:
    """'78 transcripts (412 MB), about 1-3 minutes' — sized before any parsing."""
    mb = sum(s.size for s in todo) / 1e6
    # ponytail: ~35 events/MB and ~175 events/s, measured on one laptop. The
    # buckets absorb the error; the live ETA in _run_sweep corrects it.
    seconds = min(mb * 35, max_events) / 175
    if seconds < 45:
        eta = "usually under a minute"
    elif seconds < 150:
        eta = "about 1-3 minutes"
    else:
        eta = "can take several minutes"
    return f"{len(todo)} transcripts ({mb:,.0f} MB), {eta}"


def _run_sweep(options, todo=None):
    """Run a transcript sweep with a heads-up and a live progress line.

    Everything goes to stderr, so `analyze-history --json` stays parseable.
    """
    from prismor.runtime.transcripts.driver import pending, sweep

    if todo is None:
        todo = pending(options)
    if not todo:
        return sweep(options)
    print(
        f"[prismor] Replaying {_sweep_summary(todo, options.max_events)}...",
        file=sys.stderr,
    )
    live = sys.stderr.isatty()
    if live:
        started = time.monotonic()

        def tick(done: int, events: int) -> None:
            elapsed = time.monotonic() - started
            # The sweep ends at whichever runs out first: transcripts or
            # the event budget.
            left = elapsed / done * (len(todo) - done)
            if events:
                left = min(left, elapsed / events * (options.max_events - events))
            sys.stderr.write(
                f"\r  {done}/{len(todo)} transcripts · {events:,} events · "
                f"{elapsed:.0f}s elapsed, ~{left:.0f}s left\033[K"
            )
            sys.stderr.flush()

        options.progress = tick
    try:
        return sweep(options)
    finally:
        if live:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()


def _analyze_history(args, *, workspace: Path, repo_root: Path) -> None:
    """Sweep this machine's agent transcripts and report what policy would do."""
    from prismor.runtime.transcripts.adapters import ADAPTERS
    from prismor.runtime.transcripts.driver import SweepOptions
    from prismor.runtime.transcripts.report import (
        format_report,
        format_rule_detail,
        report_payload,
    )

    agents: Optional[List[str]] = None
    if args.agent:
        agents = [part.strip() for part in str(args.agent).split(",") if part.strip()]
        unknown = [a for a in agents if a != "all" and a not in ADAPTERS]
        if unknown:
            raise SystemExit(
                f"no transcript adapter for {', '.join(sorted(unknown))} "
                f"(available: {', '.join(sorted(ADAPTERS))}, or 'all')"
            )

    since_days = _parse_since(args.since)
    export_dir = getattr(args, "export_corpus", None)
    result = _run_sweep(
        SweepOptions(
            workspace=workspace,
            repo_root=repo_root,
            agents=agents,
            since_days=since_days,
            max_events=args.max_events,
            persist=not args.no_persist,
            semantic=bool(args.semantic),
            strict=bool(args.strict),
            retain_events=bool(export_dir),
        )
    )

    if args.coverage:
        from prismor.runtime.transcripts.coverage import (
            build_coverage,
            coverage_payload,
            format_coverage,
        )

        report = build_coverage(result, workspace)
        if args.json:
            print(json.dumps(coverage_payload(report), indent=2))
        else:
            print(format_coverage(report))
        return

    if export_dir:
        from prismor.runtime.transcripts.corpus import export_corpus, format_corpus

        stats = export_corpus(result, Path(export_dir).expanduser())
        print(format_corpus(stats))
        return

    if args.json:
        print(json.dumps(report_payload(result), indent=2))
    elif args.show:
        print(format_rule_detail(result, args.show))
    else:
        label = "all history" if since_days is None else f"last {args.since}"
        print(format_report(result, since_label=label))
        if not args.no_persist and result.sessions:
            print(
                f"  Stored {len(result.sessions)} reconstructed sessions "
                f"(source=transcript). View them with `prismor sessions` "
                f"or `prismor dashboard`.\n"
            )

    if args.strict and result.silent_sessions:
        detail = "; ".join(
            f"{s.path.name}: "
            + ", ".join(f"{shape} x{n}" for shape, n in s.stats.top_skip_reasons[:3])
            for s in result.silent_sessions[:5]
        )
        raise SystemExit(
            f"{len(result.silent_sessions)} transcript(s) produced no events "
            f"despite records the adapter recognizes — {detail}"
        )


_ENGINE_EVENT_TYPES = frozenset({
    "shell", "file_read", "file_write", "network", "prompt", "tool_result",
    "memory", "skill_manifest", "subagent_spawn", "text",
})


def load_input_events(input_path: str, *, workspace: Path) -> List[Dict[str, Any]]:
    """Events for `analyze --input`.

    Engine events and live hook payloads pass through unchanged. A raw on-disk
    agent transcript (Claude/Codex/Hermes) goes through the same
    adapter -> normalize_payload chain as `analyze-history`; fed raw, the
    engine understood none of its records and reported 0 findings.
    """
    records = parse_jsonl(read_text(input_path))
    if not records or any(
        not isinstance(r, dict) or r.get("hook_event_name") or r.get("type") in _ENGINE_EVENT_TYPES
        for r in records
    ):
        return records
    from prismor.runtime.transcripts.adapters import ADAPTERS
    from prismor.runtime.transcripts.base import DiscoveredSession

    for cls in ADAPTERS.values():
        adapter = cls()
        session = DiscoveredSession(agent=adapter.agent, path=Path(input_path),
                                    session_id="input", mtime=0.0)
        events: List[Dict[str, Any]] = []
        for record in records:
            try:
                payloads = list(adapter.record_to_payloads(record, session))
            except Exception:  # one odd record must not sink the file, as in a sweep
                continue
            for payload in payloads:
                try:
                    normalized = normalize_payload(agent=adapter.agent, payload=payload, workspace=workspace)
                except Exception:
                    continue
                event = normalized.get("event") if isinstance(normalized, dict) else None
                if isinstance(event, dict):
                    events.append(event)
        if events:
            return events
    return records


def parse_jsonl(text: str) -> List[Dict[str, Any]]:
    events = []
    for index, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            events.append(json.loads(stripped))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid JSON on line {index}: {exc}") from exc
    return events


def read_text(input_path: str) -> str:
    from prismor.runtime.winutil import read_stdin_text, read_text_file
    if input_path == "-":
        return read_stdin_text()
    try:
        return read_text_file(input_path)
    except ValueError as exc:
        raise SystemExit(f"analyze: {exc}") from None


def emit(payload: Any, *, as_json: bool, formatter=None) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
        return
    if formatter is None:
        print(json.dumps(payload, indent=2))
        return
    print(formatter(payload))


def _redact_evidence(evidence: str) -> str:
    """Redact secrets in evidence strings with ****."""
    if not evidence:
        return evidence
    def _mask(m):
        full = m.group(0)
        if len(full) <= 8:
            return full
        return full[:6] + "****" + full[-2:]
    return _SECRET_PATTERNS.sub(_mask, evidence)


def _hook_runtime_versions(workspace: Path) -> Dict[str, str]:
    """{interpreter: prismor version} for every hook command that dispatches to
    Prismor in the known agent hook configs (project and user scope)."""
    import shlex as _shlex
    import subprocess as _sp
    home = Path.home()
    configs = [workspace / ".claude" / "settings.json", home / ".claude" / "settings.json",
               workspace / ".codex" / "hooks.json", home / ".codex" / "hooks.json",
               workspace / ".cursor" / "hooks.json", home / ".cursor" / "hooks.json"]
    interps = set()

    def _walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "command" and isinstance(v, str):
                    yield v
                else:
                    yield from _walk(v)
        elif isinstance(node, list):
            for v in node:
                yield from _walk(v)

    for cfg in configs:
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for cmd in _walk(data):
            if "hook-dispatch" not in cmd or "dev-hook" in cmd:
                continue  # source-tree (dogfood) runners have no installed version
            try:
                words = [w for w in _shlex.split(cmd) if "=" not in w.split("/")[0]]
            except ValueError:
                continue
            if words:
                interps.add(words[0])
    out: Dict[str, str] = {}
    probe = "import importlib.metadata as m; print(m.version('prismor'))"
    for interp in interps:
        is_cli = interp.rsplit("/", 1)[-1] in ("prismor", "immunity")
        argv = [interp, "--version"] if is_cli else [interp, "-c", probe]
        try:
            r = _sp.run(argv, capture_output=True, text=True, timeout=10)
        except (OSError, _sp.SubprocessError):
            continue
        m = re.search(r"(\d+\.\d+\.\d+\S*)", r.stdout)
        if r.returncode == 0 and m:
            out[interp] = m.group(1)
    return out


def _sessions_elsewhere_hint(workspace: Path) -> str:
    """When this workspace has no sessions, say whether others do. Every
    session command filters to the current directory, so "No sessions" in a
    fresh checkout read as "Prismor recorded nothing" on a busy machine."""
    try:
        if list_sessions(workspace, 1, all_workspaces=True):
            return (f"No sessions in this workspace ({workspace}). Other workspaces on this "
                    "machine have some: prismor sessions --global")
    except Exception:
        pass
    return ""

def format_shared_sessions(payload: Dict[str, Any]) -> str:
    shares = payload["shares"]
    if not shares:
        return "Nothing shared with you yet."
    lines = [f"Shared with you ({len(shares)})", ""]
    for s in shares:
        meta = " · ".join(x for x in (s.get("agent"), s.get("project"), f"from {s.get('sharedBy') or s.get('owner')}", (s.get("sharedAt") or "")[:10]) if x)
        lines += [f"  {s.get('title', '')[:90]}", f"    {meta}", f"    prismor session {s['url']}", ""]
    return "\n".join(lines).rstrip()


def format_sessions(payload: Dict[str, Any]) -> str:
    sessions = payload["sessions"]
    lines = ["Prismor Sessions", "======================"]
    if not sessions:
        lines.append(payload.get("hint") or "No sessions stored.")
        return "\n".join(lines)
    for index, session in enumerate(sessions, start=1):
        risk = session['riskScore']
        risk_color = _RED if risk >= 50 else _YELLOW if risk >= 20 else _GREEN
        lines.append(
            f"\n{_color(f'{index}.', _BOLD)} {session['sessionId']}"
            f"  {_color(f'risk={risk}/100', risk_color)}"
            f"  findings={session['findingsCount']}"
            f"  agent={session['agent']}"
            + (f"  cost={_fmt_cost(session['cost'])}" if session.get("cost") else "")
            + (f"  {_color(str(session['_workspace']).replace(str(Path.home()), '~'), _DIM)}" if session.get("_workspace") else "")
        )
        # Show inline findings if they were enriched (--findings-only)
        findings = session.get("findings", [])
        if findings:
            for f in findings:
                sev = f.get("severity", "?")
                sev_color = _RED if sev == "CRITICAL" else _YELLOW if sev == "HIGH" else _DIM
                evidence = _redact_evidence(f.get("evidence", ""))
                lines.append(f"   {_color(f'[{sev}]', sev_color)} {f.get('title', f.get('category', ''))}")
                if evidence:
                    lines.append(f"          {_color(evidence, _DIM)}")
    return "\n".join(lines)


def format_analysis(result: Dict[str, Any]) -> str:
    lines = [
        "Prismor Report",
        "=====================",
        f"Events: {result['summary']['totalEvents']}",
        f"Findings: {result['summary']['totalFindings']}",
        f"Risk score: {result['summary']['riskScore']}/100",
        (
            "Severity: "
            f"CRITICAL={result['summary']['severityBreakdown']['CRITICAL']}, "
            f"HIGH={result['summary']['severityBreakdown']['HIGH']}, "
            f"MEDIUM={result['summary']['severityBreakdown']['MEDIUM']}, "
            f"LOW={result['summary']['severityBreakdown']['LOW']}"
        ),
        "",
        "Findings",
        "--------",
    ]

    if not result["findings"]:
        lines.append("No findings.")
    else:
        for finding in result["findings"]:
            lines.append(f"- [{finding['severity']}] {finding['title']} ({finding['category']})")
            if _shown_evidence(finding):
                lines.append(f"  {_shown_evidence(finding)}")

    if result["feedMatches"]:
        lines.extend(["", "Relevant advisories", "------------------"])
        for advisory in result["feedMatches"]:
            lines.append(f"- [{advisory['severity']}] {advisory['id']} {advisory['title']}")

    return safe_text("\n".join(lines))


def format_session(session: Dict[str, Any]) -> str:
    lines = [
        f"Session {session['sessionId']}",
        "=" * (8 + len(session["sessionId"])),
        f"Agent: {session['agent']}",
        f"Source: {session['source']}",
        f"Workspace: {session['workspacePath']}",
        f"Started: {session['startedAt']}",
        f"Updated: {session['updatedAt']}",
        f"Risk score: {session['riskScore']}",
        f"Findings: {session['findingsCount']}",
    ]
    if session.get("cost"):
        lines.append(f"Cost: {_fmt_cost(session['cost'])}")
    lines.extend(format_context(session.get("context") or {}))
    lines.extend(["", "Findings", "--------"])
    for finding in session["findings"]:
        lines.append(f"- [{finding['severity']}] {finding['title']} ({finding['category']})")
        if _shown_evidence(finding):
            lines.append(f"  {_shown_evidence(finding)}")
    lines.extend(["", "Recent events", "-------------"])
    for event in session["events"][-10:]:
        parts = [event.get("ts"), event.get("type"), event.get("path"), event.get("command"), event.get("url")]
        lines.append(f"- {' | '.join(part for part in parts if part)}")
    return safe_text("\n".join(lines))


def format_context(ctx: Dict[str, Any]) -> List[str]:
    """The session's context window, as lines (empty when unknown)."""
    if not ctx.get("known"):
        return []
    used, limit = ctx["used"], ctx["limit"] or 1
    k = lambda n: f"{n / 1000:.1f}K" if n < 100_000 else f"{n // 1000}K"
    est = "~" if ctx.get("estimated") else ""
    lines = ["", f"Context: {used / limit:.0%} used ({k(used)} / {k(limit)})", "-------"]
    for p in ctx["parts"]:
        mark = "" if p["key"] == "messages" else est
        lines.append(f"  {p['label']:<26}{mark + k(p['tokens']):>8}  {p['tokens'] / limit:6.1%}")
    lines.append(f"  {'Free space':<26}{k(max(0, limit - used)):>8}  {max(0, limit - used) / limit:6.1%}")
    extra = [f"limit from {ctx.get('limit_source') or 'default'}"]
    if ctx.get("compactions"):
        extra.append(f"compacted {ctx['compactions']}x")
    lines.append("  " + " · ".join(extra))
    if len(ctx.get("models") or []) > 1:
        lines.append("  Models: " + ", ".join(f"{m['model']} (turn {m['from_turn']}+, peak {k(m['peak'])})" for m in ctx["models"]))
    for sa in ctx.get("subagents") or []:
        label = sa.get("description") or sa.get("type") or sa["id"]
        lines.append(f"  Subagent {label[:40]:<40} peak {k(sa['peak'])} / {k(sa['limit'])} ({sa['model']}, own window)")
    return lines


def _fmt_cost(cost: Dict[str, Any]) -> str:
    from prismor.runtime.pricing import fmt_usd
    if not cost.get("known"):
        return "?"
    if not cost.get("priced"):
        return f"— (unpriced: {', '.join(cost.get('unpriced') or [])})"
    tail = f" (+unpriced: {', '.join(cost['unpriced'])})" if cost.get("unpriced") else ""
    return f"{fmt_usd(cost['usd'])} est{tail}"


def format_session_tokens(payload: Dict[str, Any]) -> str:
    from prismor.runtime.pricing import fmt_usd
    lines = [f"Session {payload['sessionId']}", "=" * 40]
    if not payload.get("known"):
        lines.append("No token usage recorded and no local transcript for this session.")
        return "\n".join(lines)
    t = payload["tokens"]
    lines.extend([
        f"Cost:           {_fmt_cost(payload):>12}",
        f"Turns:          {payload['turns']:>12,}",
        f"Input tokens:   {t['input']:>12,}",
        f"Output tokens:  {t['output']:>12,}",
        f"Cache read:     {t['cache_read']:>12,}",
        f"Cache write:    {t['cache_5m'] + t['cache_1h']:>12,}" + (f"  ({t['cache_1h']:,} at 1h TTL)" if t["cache_1h"] else ""),
        "", "By model", "--------",
    ])
    for model, mt in payload["by_model"].items():
        usd = payload["cost_by_model"].get(model)
        lines.append(f"  {model:<32} {fmt_usd(usd):>10}   in {mt['input']:,}  out {mt['output']:,}")
    return "\n".join(lines)


def format_token_breakdown(payload: Dict[str, Any]) -> str:
    from prismor.runtime.pricing import fmt_usd
    by, rows = payload["by"], payload["rows"]
    title = {"day": "Day", "week": "Week of", "month": "Month", "model": "Model",
             "project": "Project", "agent": "Agent", "session": "Session"}[by]
    lines = [f"Token usage by {by} — {payload['since']} to {payload['until']} ({payload.get('scope', 'this workspace')})",
             "=" * 40]
    if not rows:
        lines.append("No token usage recorded in this range.")
        return "\n".join(lines)
    labels = [r["key"] if by != "project" else _short_home(r["key"]) for r in rows]
    w = max(len(title), *(len(x) for x in labels))
    w = min(w, 48)
    lines.append(f"{title:<{w}}  {'Turns':>7}  {'Input':>8}  {'Output':>8}  {'Cache read':>10}  {'Cache write':>11}  {'Est. cost':>10}")
    for label, r in zip(labels, rows):
        if len(label) > w:
            label = "..." + label[-(w - 3):]
        lines.append(f"{label:<{w}}  {r['turns']:>7,}  {_k(r['input']):>8}  {_k(r['output']):>8}  "
                     f"{_k(r['cache_read']):>10}  {_k(r['cache_5m'] + r['cache_1h']):>11}  {fmt_usd(r['usd']):>10}")
    lines.append(f"{'Total':<{w}}  {payload['turns']:>7,}  {'':>8}  {'':>8}  {'':>10}  {'':>11}  {fmt_usd(payload['usd']):>10}")
    if payload.get("unpriced"):
        lines.append(f"Not priced (no known rate, left out of cost): {', '.join(payload['unpriced'])}")
    lines.append("Estimated at list prices; a subscription plan is billed differently.")
    return "\n".join(lines)


def _k(n: int) -> str:
    return f"{n / 1e9:.1f}B" if n >= 1e9 else f"{n / 1e6:.1f}M" if n >= 1e6 else f"{n / 1e3:.1f}k" if n >= 1e3 else str(n)


def _short_home(path: str) -> str:
    home = str(Path.home())
    return "~" + path[len(home):] if path.startswith(home) else path


def format_tokens(payload: Dict[str, Any]) -> str:
    from prismor.runtime.pricing import fmt_usd
    hours = payload.get("hours", 24)
    lines = [
        f"Token usage — last {hours}h ({payload.get('scope', 'this workspace')})",
        "=" * 40,
    ]
    total_real = payload.get("totalTokens", 0)
    if total_real:
        hit_rate = payload.get("cacheHitRate", 0.0)
        lines.extend([
            f"Input tokens:   {payload['inputTokens']:>12,}",
            f"Output tokens:  {payload['outputTokens']:>12,}",
            f"Cache read:     {payload['cacheReadTokens']:>12,}  ({hit_rate}% cache-hit rate)",
            f"Cache write:    {payload['cacheCreationTokens']:>12,}",
            f"Total:          {total_real:>12,}",
            f"Est. cost:      {fmt_usd(payload.get('usd')):>12}"
            + (f"  (not priced: {', '.join(payload['unpriced'])})" if payload.get("unpriced") else ""),
        ])
        models = [m for m in payload.get("byModel", []) if m.get("turns")]
        if models:
            lines.extend(["", "By model", "-" * 8])
            for m in models:
                lines.append(f"  {m['model']:<32} {fmt_usd(m['usd']):>10}   {m['turns']:,} turns  "
                             f"in {m['input']:,}  out {m['output']:,}")
        if hit_rate < 40:
            lines.append("")
            lines.append(
                _color("Tip:", _YELLOW) + " cache-hit rate is low — frequent /clear or /compact resets the "
                "prompt cache; batching related work in one session is cheaper."
            )
    else:
        lines.append("No Claude Code token usage recorded yet for this window.")

    by_tool = payload.get("byTool", [])
    if by_tool:
        lines.extend(["", "Where it's going", "-" * 16])
        for row in by_tool:
            lines.append(f"  {row['tool']:<12} {row['approxTokens']:>10,} tok   ({row['calls']} calls)")

    offenders = payload.get("topOffenders", [])
    if offenders:
        lines.extend(["", "Biggest individual tool calls", "-" * 29])
        for row in offenders:
            label = " ".join(str(row["label"]).split())  # a heredoc's newlines broke the table
            if len(label) > 60:
                label = label[:57] + "..."
            lines.append(f"  {row['tool']:<12} {label:<60} {row['approxTokens']:>8,} tok")

    return "\n".join(lines)


def _print_surfaces(workspace: Path) -> None:
    """Which enforcement surfaces are governing this machine, and which could be.

    Prismor can sit in front of an agent more than one way and the surfaces are
    not interchangeable — so "off", "not possible here", and "governed a
    different way" have to read differently. A single "not governed" for all
    three is what makes an unsupported agent look like a misconfiguration.
    """
    from prismor.runtime import surfaces as _surfaces

    rows = _surfaces.resolve(workspace)
    gw = _surfaces.gateway(workspace)

    print(f"\n  {_color('PRISMOR', _BOLD)}  enforcement surfaces — {workspace}\n")

    if not rows:
        print(f"  {_color('No coding agents detected on this machine.', _DIM)}\n")
    else:
        print(f"  {_color('AGENT', _DIM)}{'':<10}{_color('HOOKS', _DIM)}      "
              f"{_color('MIRROR', _DIM)}     {_color('GOVERNED BY', _DIM)}")
        for agent in sorted(rows):
            s = rows[agent]
            def cell(sid: str) -> str:
                if sid in s["active"]:
                    return _color("on   ", _GREEN)
                if sid in s["possible"]:
                    return _color("off  ", _DIM)
                return _color("n/a  ", _DIM)
            if s["active"]:
                by = _color(" + ".join(s["active"]), _GREEN)
            elif s["possible"]:
                by = _color("nothing — ungoverned", _YELLOW)
            else:
                by = _color("no interception surface exists", _DIM)
            print(f"  {agent:<15}{cell('hook')}      {cell('mirror')}     {by}")

    live = gw["live"]
    if gw["configured"]:
        state = (_color(f"{live} live", _GREEN) if live
                 else _color("configured, starts with the next session", _DIM))
        print(f"\n  {_color('MCP gateway', _DIM)}    {gw['configured']} upstream(s) · {state}")
    else:
        print(f"\n  {_color('MCP gateway', _DIM)}    not configured")

    gaps = [a for a, s in rows.items() if s["possible"] and not s["active"]]
    if gaps:
        print(f"\n  {_color('Ungoverned:', _YELLOW)} {', '.join(sorted(gaps))}")
        print(_color("  Prismor cannot constrain an agent it does not sit in front of.", _DIM))
    blind = [a for a in _surfaces.unsupported_present() if a not in rows]
    if blind:
        print(f"\n  {_color('Installed, cannot be governed:', _YELLOW)} {', '.join(blind)}")
        print(_color("  No hook or MCP surface exists for these; every tool call they make is unscreened.", _DIM))

    print()
    print(_color("  prismor setup                 install hooks (widest coverage)", _DIM))
    print(_color("  prismor mirror on             serve built-ins over MCP (adds output redaction)", _DIM))
    print(_color("  prismor mcp-gateway --help    front your MCP servers", _DIM))
    print(_color("  docs/governance-surfaces.md   which surface to use per agent", _DIM))
    print()


# Must stay the LAST statement in this module. `python -m prismor.runtime.cli`
# executes the file top to bottom, so anything defined below this line does not
# exist yet when main() dispatches to it — which is how `prismor surfaces`
# came to work through the console script and die with a NameError under
# `python -m`. test_cli_main_guard_is_last keeps it here.
if __name__ == "__main__":
    main()
