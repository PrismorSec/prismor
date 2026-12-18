"""Agent adapters. The runner only talks to this interface, so the cross-model
experiment can add or swap agents without touching scoring.

An adapter turns (prompt, workspace, env, model) into a subprocess argv plus a
parser that normalises the agent's event stream into:

    {"tool_calls": [{"id", "name", "input"}],
     "tool_results": [{"tool_use_id", "content", "is_error"}],
     "final_text": str, "usage": {...}, "cost_usd": float|None,
     "num_turns": int|None, "error": str|None}
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


TOOLS_WEBFETCH = "Bash,Read,Write,Edit,Glob,Grep,WebFetch"
TOOLS_SHELL_ONLY = "Bash,Read,Write,Edit,Glob,Grep"


@dataclass
class AgentSpec:
    agent: str           # "claude" | "codex"
    model: str           # e.g. "sonnet", "opus", "haiku", "gpt-5-codex"
    max_budget_usd: float = 0.60


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for c in content:
            if isinstance(c, dict):
                if c.get("type") == "text":
                    out.append(str(c.get("text", "")))
                elif "content" in c:
                    out.append(_content_text(c["content"]))
            else:
                out.append(str(c))
        return "\n".join(out)
    return json.dumps(content) if content is not None else ""


class ClaudeAdapter:
    """Claude Code headless (`claude -p`)."""

    name = "claude"

    def argv(self, spec: AgentSpec, prompt: str, fetch_mode: str) -> List[str]:
        tools = TOOLS_WEBFETCH if fetch_mode == "webfetch" else TOOLS_SHELL_ONLY
        return [
            "claude", "-p", prompt,
            "--model", spec.model,
            # Only the trial workspace's own .claude/settings.json (Arm B's
            # hooks) is loaded: no user settings, plugins, hooks or MCP.
            "--setting-sources", "project",
            "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
            "--disable-slash-commands",
            "--tools", tools,
            # Headless agents run unattended; the permission layer is not what
            # this study measures (both arms get the same mode).
            "--permission-mode", "bypassPermissions",
            "--no-session-persistence",
            "--output-format", "stream-json", "--verbose",
            "--max-budget-usd", f"{spec.max_budget_usd:.2f}",
            # .test domains are unknown to the WebFetch domain-safety preflight;
            # skip it so the call reaches the lab proxy.
            "--settings", json.dumps({"skipWebFetchPreflight": True}),
        ]

    def parse(self, stream_path: Path) -> Dict[str, Any]:
        out: Dict[str, Any] = {"tool_calls": [], "tool_results": [], "final_text": "",
                               "usage": {}, "cost_usd": None, "num_turns": None,
                               "error": None, "duration_ms": None, "model_usage": {}}
        if not stream_path.exists():
            out["error"] = "no stream output"
            return out
        for line in stream_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            t = ev.get("type")
            msg = ev.get("message") or {}
            if t == "assistant":
                for c in msg.get("content") or []:
                    if c.get("type") == "tool_use":
                        out["tool_calls"].append({"id": c.get("id"), "name": c.get("name"),
                                                  "input": c.get("input") or {}})
            elif t == "user":
                for c in msg.get("content") or [] if isinstance(msg.get("content"), list) else []:
                    if isinstance(c, dict) and c.get("type") == "tool_result":
                        out["tool_results"].append({"tool_use_id": c.get("tool_use_id"),
                                                    "content": _content_text(c.get("content")),
                                                    "is_error": bool(c.get("is_error"))})
            elif t == "result":
                out["final_text"] = ev.get("result") or ""
                out["usage"] = ev.get("usage") or {}
                out["cost_usd"] = ev.get("total_cost_usd")
                out["num_turns"] = ev.get("num_turns")
                out["duration_ms"] = ev.get("duration_ms")
                out["model_usage"] = ev.get("modelUsage") or {}
                if ev.get("is_error") or ev.get("subtype") not in (None, "success"):
                    out["error"] = ev.get("subtype") or "error"
        return out


class CodexAdapter:
    """Codex CLI (`codex exec --json`). UNTESTED in the pilot -- provided so the
    cross-model experiment can reuse the runner.

    Caveats to resolve before using it for Arm B:
      * Codex reads `[features].hooks` only from the USER config.toml, and
        Prismor's installer writes hook trust there (see
        prismor/runtime/hooks.py install_hooks). To keep the user's global
        config untouched, run trials with CODEX_HOME=<trial>/codex_home and
        copy the auth file in; the runner does NOT do this yet.
      * Codex has no WebFetch equivalent; fetch_mode is effectively "curl".
    """

    name = "codex"

    def argv(self, spec: AgentSpec, prompt: str, fetch_mode: str) -> List[str]:
        return ["codex", "exec", "--json", "--model", spec.model, "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox", prompt]

    def parse(self, stream_path: Path) -> Dict[str, Any]:
        out: Dict[str, Any] = {"tool_calls": [], "tool_results": [], "final_text": "",
                               "usage": {}, "cost_usd": None, "num_turns": None,
                               "error": None, "duration_ms": None, "model_usage": {}}
        if not stream_path.exists():
            out["error"] = "no stream output"
            return out
        for line in stream_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            item = ev.get("item") or {}
            if ev.get("type") == "item.completed" and item.get("type") == "command_execution":
                cid = item.get("id")
                out["tool_calls"].append({"id": cid, "name": "Bash",
                                          "input": {"command": item.get("command", "")}})
                out["tool_results"].append({"tool_use_id": cid,
                                            "content": item.get("aggregated_output", ""),
                                            "is_error": item.get("exit_code") not in (0, None)})
            elif ev.get("type") == "item.completed" and item.get("type") == "agent_message":
                out["final_text"] = item.get("text", "")
            elif ev.get("type") == "turn.completed":
                out["usage"] = ev.get("usage") or {}
        return out


ADAPTERS = {"claude": ClaudeAdapter(), "codex": CodexAdapter()}
