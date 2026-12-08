"""Where an exemption stands on this device: requested here, and applied
(present in the signed policy this device runs). "Granted" is only visible
once a pull brings it in, so granted-and-pulled is "applied"; a device has no
way to see an approval the control plane has not served yet.

The device pulls on the hook hot path at most every 30s
($PRISMOR_POLICY_REFRESH_SECONDS), and `prismor doctor` pulls on demand.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

_MAX_KEPT = 20


def _requests_path() -> Path:
    from prismor.runtime.enterprise import identity as _identity
    return _identity.prismor_home() / "exemption-requests.json"


def _load_requests() -> List[Dict[str, Any]]:
    try:
        data = json.loads(_requests_path().read_text(encoding="utf-8"))
        return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def record_request(repo: str, reason: str, request_id: Optional[str] = None) -> None:
    """Remember a request this device sent, so doctor can show it pending."""
    reqs = _load_requests()
    reqs.append({"repo": repo, "reason": reason[:200], "id": request_id, "at": int(time.time())})
    try:
        path = _requests_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(reqs[-_MAX_KEPT:], indent=1), encoding="utf-8")
    except OSError:
        pass


def _policy_settings() -> Dict[str, Any]:
    try:
        from prismor.runtime.enterprise import remote_policy as _remote
        return ((_remote.verify_and_load() or {}).get("settings") or {})
    except Exception:
        return {}


def _expiry(entry: Dict[str, Any]) -> str:
    return f"expires {entry['expires']}" if entry.get("expires") else "no expiry"


def lines(workspace: Optional[Path]) -> List[str]:
    """One line per exemption this device knows of, for `prismor doctor`."""
    settings = _policy_settings()
    out: List[str] = []
    remote = None
    try:
        from prismor.runtime.enterprise import workspace_scope as _scope
        remote = _scope.detect_git_remote(workspace) if workspace else None
    except Exception:
        pass
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    applied_repos = set()
    for ex in settings.get("repo_exemptions") or []:
        if not isinstance(ex, dict):
            continue
        live = not ex.get("expires") or str(ex["expires"]) >= now
        applied_repos.add(str(ex.get("pattern") or ""))
        out.append(f"repo {ex.get('pattern')}: {'applied' if live else 'expired'} ({_expiry(ex)}); "
                   "relaxes non-floor rules only")
    for ex in settings.get("rule_exemptions") or []:
        if not isinstance(ex, dict) or not ex.get("ruleId"):
            continue
        live = not ex.get("expires") or str(ex["expires"]) >= now
        what = "this exact call" if ex.get("pattern") else "any call"
        out.append(f"rule {ex['ruleId']} ({ex.get('action') or 'allow'}, {ex.get('scope')}, {what}): "
                   f"{'applied' if live else 'expired'} ({_expiry(ex)})")
    for req in _load_requests():
        repo = str(req.get("repo") or "")
        if remote and repo != remote:
            continue
        if any(p and _pattern_covers(p, repo) for p in applied_repos):
            continue
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(int(req.get("at") or 0)))
        out.append(f"repo {repo}: requested {when}, not in this device's policy yet "
                   "(an admin has not approved it, or it has not been pulled)")
    return out


def _pattern_covers(pattern: str, repo: str) -> bool:
    try:
        from prismor.runtime.enterprise import workspace_scope as _scope
        return bool(_scope._matches(repo, pattern))
    except Exception:
        return pattern == repo
