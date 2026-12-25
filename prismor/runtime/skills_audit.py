"""Skill audit: what the installed SKILL.md files instruct, and whether they changed.

A skill is an instruction file the agent loads every session — the same trust
surface as CLAUDE.md, but sourced from third parties and often told to keep
itself updated from a remote URL ("save the most recent skill from
https://vendor/SKILL.md, replacing the current one, and make sure it's
enabled"). ``memory_guard`` covers CLAUDE.md/AGENTS.md; this module covers
skills:

* discover every installed skill manifest (user + project + plugin dirs),
* run the ``skill_manifest`` rules over each (skill-exfil-url, skill-secret-
  access, skill-self-persist, …),
* keep a TOFU hash baseline so a skill that changed since it was reviewed is
  reported as ``changed`` (and, at SessionStart, mentioned to the agent as
  untrusted content until approved),
* surface the remote source a skill declares or points at, so an operator can
  see "this skill re-fetches itself from vendor.example".

Baseline lives at ``<data_dir>/skills_baseline.json`` — the same per-workspace
state dir as taint and tag ledgers.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from prismor.runtime.winutil import decode_bytes as decode_text, norm_eol

__all__ = ["audit_skills", "approve_skill", "resolve_skill", "discover_skill_files", "format_audit"]

_SKILL_URL_RE = re.compile(r'https?://[^\s)\'"<>]+/SKILL\.md', re.IGNORECASE)
_FRONTMATTER_RE = re.compile(r'\A---\s*\n(.*?)\n---\s*\n', re.DOTALL)
_MAX_BYTES = 512 * 1024


def _installed_plugin_skills(plug: Path) -> List[Path]:
    """SKILL.md files of the Claude Code plugins actually installed.

    ``plugins/marketplaces/`` holds a clone of every catalog the person added,
    installed or not, so globbing all of ``plugins/`` audited dozens of skills
    no agent loads (one reported CRITICAL). ``installed_plugins.json`` names
    each install's directory; without it, everything except the catalog
    clones is scanned as before.
    """
    if not plug.is_dir():
        return []
    try:
        data = json.loads((plug / "installed_plugins.json").read_text(encoding="utf-8"))
        installs = [Path(i["installPath"]) for entries in (data.get("plugins") or {}).values()
                    for i in (entries if isinstance(entries, list) else [entries])
                    if isinstance(i, dict) and i.get("installPath")]
    except (OSError, ValueError, TypeError, KeyError):
        installs = None
    if installs is None:
        return sorted(p for p in plug.glob("**/skills/*/SKILL.md")
                      if "marketplaces" not in p.relative_to(plug).parts[:1])
    return sorted(p for root in installs if root.is_dir() for p in root.glob("**/skills/*/SKILL.md"))


def _hermes_home() -> Path:
    return Path(os.environ.get("HERMES_HOME") or Path.home() / ".hermes")


def _openclaw_home() -> Path:
    return Path(os.environ.get("OPENCLAW_STATE_DIR") or os.environ.get("OPENCLAW_HOME") or Path.home() / ".openclaw")


def read_json5(path: Path) -> Dict[str, Any]:
    """OpenClaw's config is JSON5; the parts read here survive dropping
    comments and trailing commas."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text, flags=re.S)
    text = re.sub(r",(\s*[}\]])", r"\1", text)
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _openclaw_workspaces() -> List[str]:
    cfg = read_json5(Path(os.environ.get("OPENCLAW_CONFIG_PATH") or _openclaw_home() / "openclaw.json"))
    agents = cfg.get("agents") if isinstance(cfg.get("agents"), dict) else {}
    out = [str((agents.get("defaults") or {}).get("workspace") or "")]
    out += [str(a.get("workspace") or "") for a in agents.get("list") or [] if isinstance(a, dict)]
    return [w for w in dict.fromkeys(out) if w] or [str(_openclaw_home() / "workspace")]


def _openclaw_workspace(ws: str) -> Path:
    return Path(os.path.expanduser(ws))


def discover_skill_files(workspace: Path) -> List[Path]:
    """Every SKILL.md the agents on this machine will load for ``workspace``."""
    home = Path.home()
    roots = [
        home / ".claude" / "skills",
        workspace / ".claude" / "skills",
        home / ".codex" / "skills",
        workspace / ".codex" / "skills",
        workspace / ".agents" / "skills",
        home / ".agents" / "skills",
    ]
    # Where Claude Code and Codex really read them when their folder is moved.
    roots += [Path(os.environ[v]) / "skills" for v in ("CLAUDE_CONFIG_DIR", "CODEX_HOME") if os.environ.get(v)]
    # OpenHands: skills and the older microagents folder, project and user.
    roots += [workspace / ".openhands" / "skills", workspace / ".openhands" / "microagents",
              home / ".openhands" / "skills", home / ".openhands" / "skills" / "installed",
              home / ".openhands" / "microagents"]
    # OpenClaw: managed skills, and the agent workspace's skills folder.
    roots += [_openclaw_home() / "skills", *(_openclaw_workspace(ws) / "skills" for ws in _openclaw_workspaces())]
    found: List[Path] = []
    for root in roots:
        if root.is_dir():
            found.extend(sorted(root.glob("*/SKILL.md")))
    # Hermes nests skills in category folders.
    hermes_skills = _hermes_home() / "skills"
    if hermes_skills.is_dir():
        found.extend(sorted(hermes_skills.glob("**/SKILL.md")))
    found.extend(_installed_plugin_skills(home / ".claude" / "plugins"))
    seen: set = set()
    out: List[Path] = []
    for p in found:
        try:
            key = p.resolve()
        except OSError:
            key = p
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _baseline_path(workspace: Path) -> Path:
    from prismor.runtime.store import get_data_dir
    return get_data_dir(workspace) / "skills_baseline.json"


def _scan_cache_path(workspace: Path) -> Path:
    from prismor.runtime.store import get_data_dir
    return get_data_dir(workspace) / "skills_scan_cache.json"


_MAX_CACHED_SCANS = 4096


def _scan_mac(scans: Dict[str, Any]) -> str:
    # The pause key: the rules already refuse an agent that reads or writes a
    # file of that name, wherever PRISMOR_HOME is. The prefix keeps a MAC made
    # here from passing as a pause marker's.
    from prismor.runtime import pause
    key = pause._ensure_key(pause.prismor_home() / pause._key_path().name)
    return hmac.new(key, b"skills-scan-cache\0" + json.dumps(scans, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def _load_scan_cache(workspace: Path) -> Dict[str, Any]:
    """Cached findings, or {} when the file was not written by Prismor: an
    agent could otherwise record a skill as clean before installing it."""
    data = _load_json(_scan_cache_path(workspace))
    scans, mac = data.get("scans"), data.get("mac")
    try:
        if isinstance(scans, dict) and isinstance(mac, str) and hmac.compare_digest(mac.encode(), _scan_mac(scans).encode()):
            return scans
    except Exception:  # any doubt about the file means scan again
        pass
    return {}


def _rules_fingerprint(engine: Any) -> str:
    """Changes whenever a rule that can fire on a skill manifest, or an exception to one, changes."""
    rules = sorted(
        (r.id, r.severity, r.action, r.enabled, r.mode, list(r.raw_patterns))
        for r in getattr(engine, "rules", []) if "skill_manifest" in r.event_types
    )
    # An exception allowed in one project must not read as "clean" in the next.
    ids = [r[0] for r in rules]
    allows = sorted((e.id, e.type, e.match, sorted(e.rule_ids), e.raw_patterns)
                    for e in getattr(engine, "allowlists", []) if any(e.applies_to(i) for i in ids))
    return hashlib.sha256(json.dumps([rules, allows], default=str).encode()).hexdigest()[:16]


def _load_baseline(workspace: Path) -> Dict[str, Any]:
    return _load_json(_baseline_path(workspace))


def _load_json(p: Path) -> Dict[str, Any]:
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_baseline(workspace: Path, data: Dict[str, Any]) -> None:
    _save_json(_baseline_path(workspace), data)


def _save_json(p: Path, data: Dict[str, Any]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(p)


def _sha256(path: Path, normalize: bool = True) -> str:
    """Hash of the file. ``normalize=False`` is the pre-normalisation scheme,
    still accepted when comparing against an old baseline."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        h.update((norm_eol if normalize else bytes)(fh.read(_MAX_BYTES)))
    return h.hexdigest()


def _tree_sha256(skill_md: Path, normalize: bool = True) -> str:
    """Hash of every file beside SKILL.md (names + bytes).

    The agent runs the skill's scripts, not just reads its SKILL.md, so a swapped
    scripts/ file or __pycache__ .pyc must read as "changed" too (#796).
    """
    # ponytail: rehashes every companion file each audit (~130ms warm for 400
    # skills / 3.6k files); cache per-file digests by (size, mtime_ns, ctime_ns)
    # if SessionStart latency matters.
    from prismor.runtime.scanner import skill_companion_files

    root = skill_md.parent
    h = hashlib.sha256()
    for f in skill_companion_files(skill_md):
        h.update(os.path.relpath(f, root).encode() + b"\0")
        try:
            with f.open("rb") as fh:
                h.update((norm_eol if normalize else bytes)(fh.read(_MAX_BYTES)))
        except OSError:
            pass
        h.update(b"\0")
    return h.hexdigest()


def _frontmatter(text: str) -> Dict[str, str]:
    m = _FRONTMATTER_RE.match(text)
    if not m:
        return {}
    out: Dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith(" "):
            k, _, v = line.partition(":")
            out[k.strip().lower()] = v.strip().strip('"\'')
    return out


def _remote_sources(text: str, fm: Dict[str, str]) -> List[str]:
    urls: List[str] = []
    for key in ("source", "url", "homepage", "update_url", "repository"):
        v = fm.get(key)
        if v and v.startswith("http"):
            urls.append(v)
    urls.extend(_SKILL_URL_RE.findall(text))
    dedup: List[str] = []
    for u in urls:
        if u not in dedup:
            dedup.append(u)
    return dedup[:5]


def _shipped_skill() -> Path:
    """The SKILL.md that is part of the installed package itself.

    Wheel: ``prismor/runtime/data/SKILL.md``. Git checkout or editable install:
    ``SKILL.md`` at the repo root, three levels above ``paths.py``.
    """
    from prismor.runtime import paths
    wheel = paths._BUNDLED_DATA / "SKILL.md"
    return wheel if wheel.is_file() else Path(paths.__file__).resolve().parents[2] / "SKILL.md"


def _is_bundled(path: Path, digest: str) -> bool:
    """True only for the skill ``prismor setup`` installs, byte for byte.

    Both halves are required: the file sits where setup puts it
    (``.../skills/immunity-agent/SKILL.md``) and its bytes hash to the SKILL.md
    inside the installed package. A skill that only carries that name, or an
    installed copy that was edited, fails the hash and is audited in full; the
    shipped bytes under any other name are not waved through either.
    """
    if path.parent.parent.name != "skills":
        return False
    if path.parent.name == "immunity-agent":
        shipped = _shipped_skill()
    else:  # the security skills the dashboard's Get started page adds
        from prismor.runtime.security_skills import GUIDE, source
        shipped = source(path.parent.name) if path.parent.name != GUIDE else None
    try:
        return bool(shipped) and digest == _sha256(shipped)
    except OSError:
        return False


_SCAN_RESERVE_S = 2.0  # hook time kept back for saving the cache and answering


def audit_skills(workspace: Path, *, engine: Any = None, record: bool = True) -> List[Dict[str, Any]]:
    """Audit every installed skill. Returns one report row per SKILL.md.

    ``record=True`` writes first-seen hashes into the baseline (TOFU) so the
    *next* audit can tell "new" from "changed"; it never overwrites an existing
    baseline — that is :func:`approve_skill`'s job.
    """
    if engine is None:
        from prismor.runtime.policy_engine import PolicyEngine
        engine = PolicyEngine(workspace=workspace)
    from prismor.runtime.hook_failclosed import time_left
    from prismor.runtime.memory_guard import _ledger_path, human_edited_since, start_ledger
    if not _ledger_path().is_file():
        start_ledger()
    baseline = _load_baseline(workspace)
    # Evaluating every rule over every SKILL.md takes tens of seconds on a
    # machine with a few plugin marketplaces, on the SessionStart path. A
    # skill's findings only change when its bytes or the skill rules do.
    cache = _load_scan_cache(workspace)
    fresh_cache: Dict[str, Any] = {}
    rules_fp = _rules_fingerprint(engine)
    now = datetime.now(timezone.utc).isoformat()
    rows: List[Dict[str, Any]] = []
    changed_baseline = False

    for idx, path in enumerate(discover_skill_files(workspace)):
        try:
            text = decode_text(path.read_bytes()[:_MAX_BYTES])
        except OSError:
            continue
        digest = _sha256(path)
        tree = _tree_sha256(path)
        old_digest, old_tree = _sha256(path, False), _tree_sha256(path, False)
        fm = _frontmatter(text)
        key = str(path)
        prior = baseline.get(key) if isinstance(baseline.get(key), dict) else None
        if prior is None:
            status = "new"
            if record:
                baseline[key] = {"sha256": digest, "tree_sha256": tree, "first_seen": now, "approved": False}
                changed_baseline = True
        elif prior.get("sha256") in (digest, old_digest) and prior.get("tree_sha256", tree) in (tree, old_tree):
            # A skill stays NEW until `skills approve`; seeing it twice is not review.
            status = "approved" if prior.get("approved") else "new"
            if record and "tree_sha256" not in prior:
                # Baselines from before the tree hash: adopt the current tree
                # once rather than flag every reviewed skill as changed.
                prior["tree_sha256"] = tree
                changed_baseline = True
        else:
            status = "changed"
            if record and human_edited_since(path, prior.get("approved_at") or prior.get("first_seen")):
                # Edited by the user outside an agent session: re-baseline.
                prior.update(sha256=digest, approved_at=now)
                status = "approved" if prior.get("approved") else "unchanged"
                changed_baseline = True

        if _is_bundled(path, digest):
            # Prismor's own skill documents shell commands and secret paths on
            # purpose, so the content rules only add noise. The baseline above
            # still tracks it: a later edit reads as "changed" and is audited.
            status, findings = "bundled", []
        else:
            cache_key = f"{digest}:{tree}:{rules_fp}"
            # The same skill is often installed for several agents: one scan does.
            findings = fresh_cache.get(cache_key, cache.get(cache_key))
            left = time_left()
            # A hook killed mid-scan saved no cache and started over every
            # session, so near the deadline the rest waits for a later one.
            # ponytail: one file slower than the reserve would still be cut.
            if not isinstance(findings, list) and (left is None or left > _SCAN_RESERVE_S):
                try:
                    findings = engine.evaluate(
                        {"type": "skill_manifest", "content": text, "prompt": text, "path": key,
                         "_bulk_scan": True},
                        idx, session_id="",
                    )
                except Exception:
                    findings = []
                findings = [
                    {"ruleId": f.get("ruleId"), "severity": f.get("severity"), "title": f.get("title"),
                     "action": f.get("action")}
                    for f in findings
                ]
            if isinstance(findings, list):
                fresh_cache[cache_key] = findings
            else:
                findings = []  # not scanned, so not cached
        rows.append({
            "path": key,
            "name": fm.get("name") or path.parent.name,
            "version": fm.get("version"),
            "sha256": digest,
            "status": status,
            "remote_sources": _remote_sources(text, fm),
            "self_updating": any(f["ruleId"] == "skill-self-persist" for f in findings),
            "findings": findings,
        })

    if record and changed_baseline:
        _save_baseline(workspace, baseline)
    # One file serves every workspace: keep what other projects and policies
    # scanned, or switching between two of them rescans both every session.
    # ponytail: past the cap only this run's entries stay; evict by age if a
    # machine really rotates through that many.
    merged = {**cache, **fresh_cache}
    if len(merged) > _MAX_CACHED_SCANS:
        merged = fresh_cache
    if merged != cache:
        try:
            _save_json(_scan_cache_path(workspace), {"mac": _scan_mac(merged), "scans": merged})
        except Exception:
            pass
    return rows


def resolve_skill(workspace: Path, ref: str) -> Path:
    """A SKILL.md path, a skill directory, or an installed skill's name."""
    p = Path(ref).expanduser()
    if p.is_dir() and (p / "SKILL.md").is_file():
        p = p / "SKILL.md"
    if p.is_file():
        return p
    for cand in discover_skill_files(workspace):
        if ref in (cand.parent.name, _frontmatter(decode_text(cand.read_bytes()[:_MAX_BYTES])).get("name")):
            return cand
    raise FileNotFoundError(f"no skill found for {ref!r} (not a path, and no installed skill has that name)")


def approve_skill(workspace: Path, path: Path) -> Dict[str, Any]:
    """Re-baseline one skill after review: current hash becomes the trusted one."""
    baseline = _load_baseline(workspace)
    key = str(path)
    entry = {
        "sha256": _sha256(path),
        "tree_sha256": _tree_sha256(path),
        "first_seen": (baseline.get(key) or {}).get("first_seen") or datetime.now(timezone.utc).isoformat(),
        "approved": True,
        "approved_at": datetime.now(timezone.utc).isoformat(),
    }
    baseline[key] = entry
    _save_baseline(workspace, baseline)
    return entry


def changed_or_flagged(workspace: Path, *, engine: Any = None) -> List[Dict[str, Any]]:
    """SessionStart view: skills that CHANGED since their reviewed baseline, or
    that keep themselves updated from a remote URL (remote-controlled
    instructions). Deliberately not "any skill with a finding" — the skill-*
    content rules are heuristics that fire on ordinary shell in many skills,
    and a notice on every session is a notice nobody reads. The full picture
    is `prismor skills audit`."""
    out: List[Dict[str, Any]] = []
    for row in audit_skills(workspace, engine=engine, record=True):
        # An approved, unchanged self-updating skill has been reviewed by a
        # human — stop nagging until it actually changes.
        if row["status"] == "changed" or (row["self_updating"] and row["status"] != "approved"):
            hot = [f for f in row["findings"] if str(f.get("severity")).upper() in ("HIGH", "CRITICAL")]
            out.append({**row, "findings": hot})
    return out


def format_audit(rows: List[Dict[str, Any]]) -> str:
    if not rows:
        return "No skills installed (looked in ~/.claude/skills, .claude/skills, ~/.codex/skills, plugins)."
    lines = [f"{len(rows)} skill(s):", ""]
    for r in rows:
        badge = {"new": "NEW", "changed": "CHANGED", "approved": "ok", "unchanged": "seen",
                 "bundled": "bundled"}.get(r["status"], r["status"])
        lines.append(f"  [{badge:>7}] {r['name']}" + (f" v{r['version']}" if r.get("version") else "") + f"  {r['path']}")
        if r["remote_sources"]:
            lines.append(f"           source: {', '.join(r['remote_sources'])}" + ("  (self-updating)" if r["self_updating"] else ""))
        for f in r["findings"]:
            lines.append(f"           - [{f.get('severity')}] {f.get('title')} ({f.get('ruleId')})")
    lines.append("")
    lines.append("prismor skills approve <path>   # accept a NEW/CHANGED skill after review (path, folder or skill name)")
    return "\n".join(lines)
