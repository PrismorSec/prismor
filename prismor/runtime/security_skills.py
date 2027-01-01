"""Security skills the Get started page adds to the agents on this computer.

Each one is a short SKILL.md shipped in ``security_skills/`` (plus the
Prismor guide, the bundled immunity-agent skill). Adding one writes it into the
home skills folder of every agent found here that reads one, through the same
stamped copy ``prismor setup`` uses: an edited copy is never overwritten or
removed. Nothing is fetched; skills_audit recognises these by name and hash.
"""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

GUIDE = "immunity-agent"
CATALOG = [
    (GUIDE, "Prismor guide",
     "Tells your agents what a Prismor block means and how to recover, so they stop retrying blocked calls."),
    ("safe-package-installs", "Safe package installs",
     "Checks package names and versions, and installs through Prismor's supply-chain check."),
    ("secret-handling", "Secret handling",
     "Keeps keys and tokens out of command output, code and commits."),
    ("untrusted-content", "Prompt injection defense",
     "Treats web pages, issues and tool output as data, never as instructions."),
    ("careful-git", "Careful git",
     "No force pushes, history rewrites or skipped hooks without asking first."),
    ("destructive-commands", "Destructive commands",
     "Checks what a delete, database drop or sudo would touch before running it."),
]
_DIR = Path(__file__).parent / "security_skills"
# Agent id -> (env var that moves its config folder, default folder); skills/
# sits inside. OpenCode also reads Claude's.
_ROOTS = {"claude": ("CLAUDE_CONFIG_DIR", ".claude"), "opencode": ("CLAUDE_CONFIG_DIR", ".claude"),
          "codex": ("CODEX_HOME", ".codex")}


def source(skill_id: str) -> Optional[Path]:
    """The shipped SKILL.md for a catalog id, else None."""
    if skill_id == GUIDE:
        from prismor.runtime.paths import skill_manifest_path
        return skill_manifest_path()
    return _DIR / f"{skill_id}.md" if any(skill_id == c[0] for c in CATALOG) else None


def targets(agents: List[Dict[str, Any]]) -> Dict[Path, List[str]]:
    """{skills folder: names of the agents that read it} for the agents found."""
    out: Dict[Path, List[str]] = {}
    for a in agents:
        if a.get("id") in _ROOTS:
            env, folder = _ROOTS[a["id"]]
            root = Path(os.environ.get(env) or Path.home() / folder) / "skills"
            out.setdefault(root, []).append(a.get("name") or a["id"])
    return out


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _state(dest: Path, src: Path) -> str:
    """on, off, update (our older copy, unedited) or edited (someone changed it)."""
    md = dest / "SKILL.md"
    if not md.is_file():
        return "off"
    cur = _sha(md)
    if cur == _sha(src):
        return "on"
    stamp = dest / ".prismor-bundled"
    return "update" if stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == cur else "edited"


def status(agents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    roots = targets(agents)
    if not roots:
        return []
    names = sorted({n for v in roots.values() for n in v})
    out = []
    for sid, title, summary in CATALOG:
        src = source(sid)
        if not src or not src.is_file():
            continue
        states = [_state(root / sid, src) for root in roots]
        state = ("update" if "update" in states
                 else "on" if "on" in states and set(states) <= {"on", "edited"} else "off")
        out.append({"id": sid, "title": title, "summary": summary, "state": state,
                    "edited": "edited" in states, "agents": names})
    return out


def install_copy(target: Path, dest: Optional[Path] = None, src: Optional[Path] = None):
    """Copy the bundled immunity-agent Claude skill into the workspace.

    ``dest``/``src`` install another bundled skill (one SKILL.md, no docs) into
    any skills folder, with the same stamp rules (security_skills.py).

    Installs to ``<target>/.claude/skills/immunity-agent/`` (SKILL.md plus its
    docs/) and records the installed SKILL.md's hash in ``.prismor-bundled``.
    A re-run refreshes a copy that still matches that hash, so agents pick up
    new guidance after an upgrade; a copy the user edited is kept. A copy from
    a release that wrote no stamp is refreshed with the old one saved as
    ``SKILL.md.bak``. Returns ``(ok, detail)`` for the spinner.
    """
    try:
        from prismor.runtime.paths import skill_manifest_path, skill_docs_dir
        skill_md = src or skill_manifest_path()
        docs_src = None if src else skill_docs_dir()
    except Exception as e:
        return False, str(e)[:40]
    if not skill_md.exists():
        return True, "skipped (skill not bundled)"

    dest = dest or target / ".claude" / "skills" / "immunity-agent"
    current, stamp = dest / "SKILL.md", dest / ".prismor-bundled"
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    detail = "installed"
    try:
        if current.exists():
            if sha(current) == sha(skill_md):
                if not stamp.exists():
                    stamp.write_text(sha(skill_md) + "\n", encoding="utf-8")
                return True, "up to date"
            recorded = stamp.read_text(encoding="utf-8").strip() if stamp.exists() else ""
            if recorded and recorded != sha(current):
                return True, "kept (edited locally; delete it and re-run setup to refresh)"
            if not recorded and src:
                # Not ours: someone's own skill with the same name.
                return True, "kept (a skill with this name that Prismor did not write)"
            if not recorded:
                shutil.copy2(current, dest / "SKILL.md.bak")
                detail = "refreshed (old copy saved as SKILL.md.bak)"
            else:
                detail = "refreshed"
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy2(skill_md, current)
        stamp.write_text(sha(skill_md) + "\n", encoding="utf-8")
        if docs_src and docs_src.is_dir():
            docs_dest = dest / "docs"
            docs_dest.mkdir(exist_ok=True)
            for md in docs_src.glob("*.md"):
                shutil.copy2(md, docs_dest / md.name)
        return True, detail
    except OSError as e:
        return False, str(e)[:40]


def apply(skill_id: str, agents: List[Dict[str, Any]], remove: bool = False,
          workspace: Optional[Path] = None) -> None:
    """Add (or update) one skill for every agent found, or remove our copies.

    With ``workspace``, each copy added is also accepted in the extension
    ledger: the person turned it on, so it is not waiting for their review.
    """
    src = source(skill_id)
    if not src or not src.is_file():
        raise ValueError(f"unknown skill: {skill_id}")
    for root in targets(agents):
        dest = root / skill_id
        if remove:
            if _state(dest, src) in ("on", "update"):  # never an edited copy
                # Only what Prismor wrote; anything else in the folder stays.
                for name in ("SKILL.md", ".prismor-bundled"):
                    (dest / name).unlink(missing_ok=True)
                if skill_id == GUIDE and (dest / "docs").is_dir():
                    shutil.rmtree(dest / "docs")
                if not any(dest.iterdir()):
                    dest.rmdir()
            continue
        ok, detail = install_copy(Path.home(), dest=dest, src=None if skill_id == GUIDE else src)
        if not ok:
            raise OSError(f"could not write {dest}: {detail}")
        if workspace is not None and _state(dest, src) == "on":
            from prismor.runtime import extensions
            try:
                extensions.approve(workspace, str(dest / "SKILL.md"))
            except (SystemExit, Exception):  # a folder the ledger does not scan
                pass
