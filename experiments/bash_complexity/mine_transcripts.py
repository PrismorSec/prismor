"""Mine Bash commands from local Claude Code transcripts for the replay corpus.

    python3 experiments/bash_complexity/mine_transcripts.py [--root ~/.claude/projects] \
        [--out experiments/bash_complexity/replay.local.jsonl]

Every command is scrubbed before it is written: anything a Prismor cloaking
pattern or the generic rules below call a credential becomes
@@SECRET:redacted@@, email addresses become user@example.com, IPv4 addresses
become 192.0.2.x (TEST-NET). Commands that still look secret-bearing after
that are dropped, not kept. The output is gitignored (replay.local.jsonl): the
repo is public, so only a hand-reviewed sample goes into dataset.jsonl.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from pathlib import Path

PLACEHOLDER = "@@SECRET:redacted@@"

# Generic shapes on top of the cloaking patterns. Conservative on purpose: a
# false redaction costs one token of training signal, a miss leaks a secret.
_GENERIC = [
    r"(?i)\b(?:authorization|x-api-key|api[_-]?key|token|secret|password|passwd|pwd)\b\s*[:=]\s*['\"]?[^\s'\"&;|]{6,}",
    r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}",
    r"\b(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abpr]|glpat|AKIA|ASIA)[-_A-Za-z0-9]{12,}",
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",  # JWT
    r"(?i)(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s/:@]+:[^\s/@]+@",  # creds in URL
    r"(?i)(?:--password|--token|--api-key|--secret|-p)\s*=?\s*['\"]?(?=[^\s'\"]*\d)[^\s'\"-][^\s'\"]{5,}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
]
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4 = re.compile(r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(\d{1,3}\.){3}\d{1,3}\b")
# Long opaque runs that are not a git sha / sha256 (pure hex) and not a path.
_OPAQUE = re.compile(r"(?<![/\w.])[A-Za-z0-9+/_-]{40,}={0,2}(?![/\w])")
_HEX_ONLY = re.compile(r"^[0-9a-f]+$")


def _entropy(s: str) -> float:
    import math
    from collections import Counter
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _looks_opaque(tok: str) -> bool:
    """A token-shaped run: mixed case and digits, high entropy, and not a path
    or kebab/snake identifier (those are most long runs in real commands)."""
    if "/" in tok and all(len(seg) < 32 for seg in tok.split("/")):
        return False
    if not (re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok)):
        return False
    return _entropy(tok) >= 4.3


def _patterns():
    pats = [re.compile(p) for p in _GENERIC]
    try:
        from prismor.runtime.cloaking.patterns import builtin_patterns
        for p in builtin_patterns():
            try:
                pats.append(re.compile(p))
            except re.error:
                pass
    except Exception as exc:  # the miner still runs on the generic rules
        sys.stderr.write(f"cloaking patterns unavailable: {exc}\n")
    return pats


_PATS = None


def scrub(cmd: str):
    """(scrubbed command, dropped?)."""
    global _PATS
    if _PATS is None:
        _PATS = _patterns()
    out = cmd
    for p in _PATS:
        out = p.sub(PLACEHOLDER, out)
    out = _EMAIL.sub(lambda m: m.group(0) if m.group(0).startswith("@@SECRET") else "user@example.com", out)
    out = _IPV4.sub("192.0.2.1", out)
    for m in _OPAQUE.finditer(out):
        tok = m.group(0)
        if _HEX_ONLY.match(tok) or "SECRET" in tok or not _looks_opaque(tok):
            continue
        # A long opaque blob with mixed case and digits: an encoded payload
        # or a token. Keep it only if it is plainly base64 of printable text
        # (an obfuscation sample we want); otherwise drop the command.
        import base64
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False)
            if dec and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
                continue
        except Exception:
            pass
        return out, True
    return out, False


def iter_commands(root: Path):
    for path in sorted(glob.glob(str(root / "*" / "*.jsonl"))):
        project = Path(path).parent.name
        try:
            fh = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                if '"Bash"' not in line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                msg = rec.get("message") or {}
                content = msg.get("content") if isinstance(msg, dict) else None
                if not isinstance(content, list):
                    continue
                for block in content:
                    if (isinstance(block, dict) and block.get("type") == "tool_use"
                            and block.get("name") == "Bash"):
                        cmd = (block.get("input") or {}).get("command")
                        if isinstance(cmd, str) and cmd.strip():
                            yield project, cmd


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.expanduser("~/.claude/projects"))
    ap.add_argument("--out", default=str(Path(__file__).with_name("replay.local.jsonl")))
    args = ap.parse_args()
    seen = set()
    total = dropped = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for project, cmd in iter_commands(Path(args.root)):
            total += 1
            clean, drop = scrub(cmd)
            if drop:
                dropped += 1
                continue
            if clean in seen:
                continue
            seen.add(clean)
            out.write(json.dumps({"command": clean, "project": project}) + "\n")
    print(f"commands seen={total} unique_kept={len(seen)} dropped_secretlike={dropped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
