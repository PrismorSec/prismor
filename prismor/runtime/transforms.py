"""Named action transforms for the R4 MODIFY verdict.

A policy rule may resolve to ``action: modify`` and name a transform via
``transform: <name>``. When such a finding blocks a ``PreToolUse`` event on an
agent that can rewrite tool input (see :mod:`prismor.runtime.hook_caps`), the
hook dispatcher rewrites the input through the named transform and emits it in
that agent's shape — the action still runs, but in a safer form. On any surface
that cannot rewrite tool input (Copilot, Cursor, framework adapters), the caller
fails closed to DENY rather than silently allowing the un-transformed action.

A transform receives the raw hook ``payload`` plus context and returns a Claude
hook-output dict (carrying ``updatedInput``), or ``None`` when it declines / is
not applicable — in which case the caller treats the MODIFY as unsatisfiable and
denies.

Two transforms ship today; both generalize behavior that already existed as
one-off paths:

  - ``sandbox`` — wrap a Bash command into the Prismor sandbox runner
    (reuses :func:`prismor.runtime.sandbox.claude_updated_input`).
  - ``cloak``   — secret substitution; applied out-of-band by the decloak hook,
    so the inline rewrite is a no-op placeholder registered for policy symmetry.

New transforms register with :func:`register` and become available to policy
authors immediately.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

# A transform maps (payload, workspace, mode) -> Claude hookSpecificOutput dict
# with an ``updatedInput`` key, or None if it cannot apply.
TransformFn = Callable[..., Optional[Dict[str, Any]]]

_REGISTRY: Dict[str, TransformFn] = {}


def register(name: str) -> Callable[[TransformFn], TransformFn]:
    """Decorator: register ``fn`` as the transform named ``name``."""

    def _wrap(fn: TransformFn) -> TransformFn:
        _REGISTRY[name] = fn
        return fn

    return _wrap


def available(name: str) -> bool:
    """True when a transform named ``name`` is registered."""
    return name in _REGISTRY


def names() -> list[str]:
    """Sorted list of registered transform names (for docs / validation)."""
    return sorted(_REGISTRY)


def apply_transform(
    name: str,
    *,
    payload: Dict[str, Any],
    workspace: Path,
    mode: str,
) -> Optional[Dict[str, Any]]:
    """Run the named transform.

    Returns a Claude hook-output dict with ``updatedInput`` when the transform
    applied, or ``None`` when the transform is unknown, declined, or raised
    (the caller must then fail closed to DENY).
    """
    fn = _REGISTRY.get(name)
    if fn is None:
        return None
    try:
        return fn(payload=payload, workspace=workspace, mode=mode)
    except Exception:
        # A transform that errors must not fall through to ALLOW — return None
        # so the caller denies. Failures are best-effort observable upstream.
        return None


@register("sandbox")
def _sandbox_transform(*, payload, workspace, mode):
    """Rewrite a Bash command to run under the Prismor sandbox."""
    from prismor.runtime import sandbox as _sandbox

    return _sandbox.claude_updated_input(
        payload, root=_sandbox.project_root(payload, Path(workspace))
    )


@register("cloak")
def _cloak_transform(*, payload, workspace, mode):
    """Secret substitution is applied by the decloak hook, not here.

    Registered so ``action: modify, transform: cloak`` validates; the inline
    rewrite is a no-op (returns None), so this transform alone will fail closed
    unless secret substitution has already been handled out-of-band.
    """
    return None


@register("memory_redact")
def _memory_redact_transform(*, payload, workspace, mode):
    """Strip flagged operational directives from a write to an instruction file.

    The memory-poisoning rules are detection-only by design — a poisoned line
    already on disk cannot be un-read, which is what the SessionStart
    counter-instruction is for. A *write*, though, is interceptable: this drops
    the offending lines before they ever land, so the next session has nothing
    to load.

    Reuses the compiled ``memory-directive-on-write`` patterns rather than
    restating them, so an overlay that tunes the rule automatically tunes what
    gets redacted. Declines (``None``) when nothing matched, which the caller
    treats as an unsatisfiable MODIFY and denies — so this never silently
    passes a write it failed to clean.
    """
    from prismor.runtime.policy_engine import PolicyEngine

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    # Write carries `content`; a plain Edit carries `new_string`.
    key = next((k for k in ("content", "new_string") if tool_input.get(k)), "")
    if not key:
        return None

    rule = next(
        (r for r in PolicyEngine(workspace=Path(workspace)).rules
         if r.id == "memory-directive-on-write"),
        None,
    )
    if rule is None:
        return None

    kept: list[str] = []
    removed = 0
    for line in str(tool_input[key]).splitlines(keepends=True):
        if line.strip() and rule.patterns.search(line):
            removed += 1
            continue
        kept.append(line)
    if not removed:
        return None

    new_input = dict(tool_input)
    new_input[key] = "".join(kept)
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": new_input,
        }
    }


@register("pii_redact")
def _pii_redact_transform(*, payload, workspace, mode):
    """Strip sensitive values from an outbound shell command before it runs.

    Applies only to values the data-boundary classifier found in URL query
    strings and request bodies (``curl -d … https://…?email=…``). Values passed
    as CLI flags are never redacted here — the engine downgrades those to
    step_up, because dropping a required flag breaks the command and sends the
    agent hunting for another way to supply the value. Declines (``None`` →
    deny) when nothing could be located, so a call is never silently passed
    through un-cleaned.
    """
    from prismor.runtime.data_boundary import (
        DataBoundaryPolicy, classify, extract_outbound, redact_command,
    )
    from prismor.runtime.policy_engine import PolicyEngine

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None

    try:
        policy = PolicyEngine(workspace=Path(workspace)).data_boundary
    except Exception:
        policy = DataBoundaryPolicy()

    matches = []
    for ob in extract_outbound({"type": "shell", "command": command}):
        if ob.dest is not None and ob.dest.is_private:
            continue
        for ctx, text in ob.parts:
            if ctx in ("query", "body", "header"):
                matches.extend(m for m in classify(text, policy=policy, context=ctx)
                               if not m.synthetic)
    if not matches:
        return None
    new_command, n = redact_command(command, matches)
    if not n or new_command == command:
        return None
    kinds = sorted({m.kind for m in matches})
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": {**tool_input, "command": new_command},
        },
        # Surfaced to the user (and model) so a changed call is never a mystery.
        "systemMessage": (
            f"Prismor redacted {', '.join(kinds)} from this outbound call "
            f"(policy: data_boundary). {n} value(s) replaced with [REDACTED:*]."
        ),
    }


def _rewrite_strings(value: Any, settings: Any) -> Tuple[Any, int]:
    """Mask PII in every string of a tool-input tree. Returns ``(value, count)``."""
    from prismor.runtime.pii import anonymize, detect

    count = 0

    def _one(text: str) -> str:
        nonlocal count
        found = detect(text, settings)
        if not found.hits:
            return text
        updated = anonymize(text, found.hits, settings.mask_style)
        if updated != text:
            count += len(found.hits)
        return updated

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _one(node)
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        return node

    return _walk(value), count


@register("pii_ner_redact")
def _pii_ner_redact_transform(*, payload, workspace, mode):
    """Mask NER/Presidio hits in a tool's input before the call runs.

    Applies when ``settings.pii.action`` is ``redact`` and ``mode`` is
    ``enforce``. Entity types are named in the system message; the values
    are not. Declines (``None`` → deny) when nothing was masked, so a call
    is never passed through un-cleaned after a redact verdict.
    """
    from prismor.runtime.policy_engine import PolicyEngine

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    try:
        settings = PolicyEngine(workspace=Path(workspace)).pii
    except Exception:
        return None
    if not settings.enabled or settings.action != "redact" or settings.mode != "enforce":
        return None
    rewritten, count = _rewrite_strings(tool_input, settings)
    if not count or rewritten == tool_input:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": rewritten,
        },
        "systemMessage": (
            f"Prismor redacted {count} PII value(s) from this call "
            "(policy: settings.pii, style: "
            f"{settings.mask_style})."
        ),
    }


_PROTECTED_BRANCH_RE = None


def _is_protected_ref(token: str) -> bool:
    """True when a git push ref/refspec targets a protected branch."""
    import re

    global _PROTECTED_BRANCH_RE
    if _PROTECTED_BRANCH_RE is None:
        _PROTECTED_BRANCH_RE = re.compile(
            r"^(?:refs/heads/)?(?:main|master|trunk|production|release[\w/.-]*)$",
            re.IGNORECASE,
        )
    ref = token.strip().strip("'\"")
    if not ref:
        return False
    # Refspec forms: `HEAD:main`, `+HEAD:refs/heads/main`, `:main`, `+main`.
    if ":" in ref:
        ref = ref.rsplit(":", 1)[-1]
    ref = ref.lstrip("+")
    return bool(_PROTECTED_BRANCH_RE.match(ref))


def _current_git_branch(workspace: Path) -> Optional[str]:
    """Best-effort current branch name for ``workspace``, or None."""
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "symbolic-ref", "--short", "HEAD"],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if proc.returncode == 0:
            branch = proc.stdout.strip()
            return branch or None
    except Exception:
        return None
    return None


def _rewrite_git_push_segment(segment: str, workspace: Path) -> Tuple[str, bool, bool]:
    """Rewrite ``--force`` / ``-f`` to ``--force-with-lease`` in one shell segment.

    Returns ``(new_segment, changed, declined)``. ``declined=True`` means the
    segment is a force push to a protected branch (or an indeterminate branch),
    so the caller must fail closed to DENY.
    """
    import re
    import shlex

    try:
        tokens = shlex.split(segment, posix=True)
    except ValueError:
        return segment, False, False
    if not tokens:
        return segment, False, False

    # Skip leading env assignments or common wrappers (sudo, env, etc.).
    i = 0
    while i < len(tokens) and ("=" in tokens[i] and not tokens[i].startswith("-")):
        i += 1
    if i >= len(tokens):
        return segment, False, False
    prog = Path(tokens[i]).name
    if prog != "git":
        return segment, False, False
    i += 1

    # Walk git global options before the subcommand.
    git_opts_with_arg = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
    effective_cwd = workspace
    while i < len(tokens) and tokens[i].startswith("-"):
        tok = tokens[i]
        if tok == "-C" and i + 1 < len(tokens):
            effective_cwd = (effective_cwd / tokens[i + 1]).resolve()
            i += 2
        elif tok in git_opts_with_arg and i + 1 < len(tokens):
            i += 2
        else:
            i += 1
    if i >= len(tokens) or tokens[i] != "push":
        return segment, False, False
    push_idx = i

    # Inspect push arguments after `push`, stopping option parsing at `--`.
    push_opts_with_arg = {
        "-o", "--push-option", "--repo", "--receive-pack", "--exec", "--force-with-lease",
    }
    has_force = False
    pushes_all = False
    positional: list[str] = []
    j = push_idx + 1
    end_of_opts = False
    while j < len(tokens):
        tok = tokens[j]
        if not end_of_opts and tok == "--":
            end_of_opts = True
            j += 1
            continue
        if not end_of_opts and tok.startswith("-"):
            if tok == "--force":
                has_force = True
            elif tok in ("--all", "--branches", "--mirror"):
                pushes_all = True
            elif tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
                has_force = True
            if tok in push_opts_with_arg and j + 1 < len(tokens):
                j += 2
                continue
            j += 1
            continue
        positional.append(tok)
        j += 1

    if not has_force:
        return segment, False, False

    # `--all` / `--branches` / `--mirror` can force-push protected branches.
    if pushes_all:
        return segment, False, True

    def _head_is_protected() -> bool:
        branch = _current_git_branch(effective_cwd)
        return not branch or branch == "HEAD" or _is_protected_ref(branch)

    def _targets_current_branch(ref_token: str) -> bool:
        raw = ref_token.strip().strip("'\"")
        if ":" in raw:
            src, dst = raw.rsplit(":", 1)
            src = src.lstrip("+")
            dst = dst.lstrip("+")
            # `HEAD:` (empty dst) or `...:HEAD` / `...:@`
            return dst in ("", "HEAD", "@") or (dst == "" and src in ("HEAD", "@"))
        ref = raw.lstrip("+")
        return ref in ("HEAD", "@")

    # Refuse protected branches (fail closed to DENY).
    # `git push <remote> <ref>...`: refs are positional[1:] (or positional[0] if
    # it looks like a refspec with `:` or `+`).
    refs = positional[1:] if len(positional) >= 2 else []
    if len(positional) == 1 and (":" in positional[0] or positional[0].startswith("+")):
        refs = [positional[0]]

    if refs:
        for r in refs:
            if _is_protected_ref(r):
                return segment, False, True
            if _targets_current_branch(r) and _head_is_protected():
                return segment, False, True
    else:
        # Bare `git push --force` (or `git push --force origin`): check HEAD.
        if _head_is_protected():
            return segment, False, True

    # Perform minimal token-level rewrite preserving surrounding whitespace/quotes
    # by rebuilding only the `git ... push ...` segment cleanly with shlex.join.
    out_tokens = list(tokens[: push_idx + 1])
    end_of_opts = False
    j = push_idx + 1
    changed = False
    while j < len(tokens):
        tok = tokens[j]
        if not end_of_opts and tok == "--":
            end_of_opts = True
            out_tokens.append(tok)
            j += 1
            continue
        if not end_of_opts and tok == "--force":
            out_tokens.append("--force-with-lease")
            changed = True
            j += 1
            continue
        if not end_of_opts and tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
            rest = tok[1:].replace("f", "")
            if rest:
                out_tokens.append(f"-{rest}")
            out_tokens.append("--force-with-lease")
            changed = True
            j += 1
            continue
        out_tokens.append(tok)
        j += 1

    if not changed:
        return segment, False, False
    # Preserve leading/trailing whitespace around the segment.
    m_lead = re.match(r"^\s*", segment)
    m_trail = re.search(r"\s*$", segment)
    lead = m_lead.group(0) if m_lead else ""
    trail = m_trail.group(0) if m_trail else ""
    return f"{lead}{shlex.join(out_tokens)}{trail}", True, False


@register("safe_git_push")
def _safe_git_push_transform(*, payload, workspace, mode):
    """Upgrade ``git push --force`` / ``-f`` on feature branches to ``--force-with-lease``.

    Demonstrates the nudge-over-block pattern (issue #1202): instead of hard-
    blocking a feature-branch force push, Prismor rewrites the flag to the
    safer lease check and tells both the model (``additionalContext``) and the
    human (``systemMessage``) why. Force pushes targeting protected branches
    (``main``, ``master``, ``trunk``, ``production``, ``release*``) or an
    indeterminate ``HEAD`` still decline (``None`` → fail closed to DENY).
    """
    import re

    from prismor.runtime.shell_context import data_heredoc_spans

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None

    # Preserve the separators and every segment inside a data heredoc.
    parts = re.split(r"(\&\&|\|\||;|\||\n)", command)
    data_spans = data_heredoc_spans(command)
    rewritten_parts: list[str] = []
    any_changed = False
    offset = 0
    for idx, part in enumerate(parts):
        part_start = offset
        offset += len(part)
        if idx % 2 == 1 or any(
            part_start < body_end and body_start < offset for body_start, body_end in data_spans
        ):
            rewritten_parts.append(part)
            continue
        new_seg, changed, declined = _rewrite_git_push_segment(part, Path(workspace))
        if declined:
            return None
        if changed:
            any_changed = True
        rewritten_parts.append(new_seg)

    if not any_changed:
        return None
    new_command = "".join(rewritten_parts)
    if new_command == command:
        return None

    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": {**tool_input, "command": new_command},
            "additionalContext": (
                "Prismor nudged this tool call: rewrote `git push --force` to "
                "`git push --force-with-lease` so remote commits you have not "
                "fetched cannot be overwritten. Use `--force-with-lease` directly "
                "on future feature-branch pushes."
            ),
        },
        "systemMessage": (
            "Prismor nudged git push: rewrote --force -> --force-with-lease"
        ),
    }


def _rewrite_shell_segments(
    command: str,
    rewriter: Callable[[str], Tuple[str, bool, bool]],
) -> Optional[str]:
    """Apply a per-segment rewriter across ``&&``, ``||``, ``;``, ``|``, newlines."""
    import re

    parts = re.split(r"(\&\&|\|\||;|\||\n)", command)
    out: list[str] = []
    any_changed = False
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
            continue
        new_seg, changed, declined = rewriter(part)
        if declined:
            return None
        if changed:
            any_changed = True
        out.append(new_seg)
    if not any_changed:
        return None
    new_command = "".join(out)
    return None if new_command == command else new_command


def _split_git_subcommand(segment: str, expected: str):
    """Return ``(tokens, subcmd_idx, lead, trail)`` if ``segment`` runs ``git ... <expected>``."""
    import re
    import shlex

    try:
        tokens = shlex.split(segment, posix=True)
    except ValueError:
        return None
    i = 0
    while i < len(tokens) and ("=" in tokens[i] and not tokens[i].startswith("-")):
        i += 1
    if i >= len(tokens) or Path(tokens[i]).name != "git":
        return None
    i += 1
    git_opts_with_arg = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
    while i < len(tokens) and tokens[i].startswith("-"):
        tok = tokens[i]
        i += 2 if tok in git_opts_with_arg and i + 1 < len(tokens) else 1
    if i >= len(tokens) or tokens[i] != expected:
        return None
    m_lead = re.match(r"^\s*", segment)
    m_trail = re.search(r"\s*$", segment)
    return tokens, i, (m_lead.group(0) if m_lead else ""), (m_trail.group(0) if m_trail else "")


@register("safe_git_clean")
def _safe_git_clean_transform(*, payload, workspace, mode):
    """Rewrite ``git clean -f...`` / ``--force`` to dry-run preview (``-n``)."""
    import shlex

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None

    def _rewrite_seg(segment: str) -> Tuple[str, bool, bool]:
        parsed = _split_git_subcommand(segment, "clean")
        if parsed is None:
            return segment, False, False
        tokens, sub_idx, lead, trail = parsed
        out = list(tokens[: sub_idx + 1])
        end_of_opts = False
        changed = False
        has_dry = False
        for tok in tokens[sub_idx + 1 :]:
            if not end_of_opts and tok == "--":
                end_of_opts = True
                out.append(tok)
                continue
            if not end_of_opts and tok in ("-n", "--dry-run"):
                has_dry = True
                out.append(tok)
                continue
            if not end_of_opts and tok == "--force":
                out.append("--dry-run")
                changed = True
                has_dry = True
                continue
            if not end_of_opts and tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
                if "n" in tok[1:]:
                    has_dry = True
                    out.append(tok)
                    continue
                replaced = "-" + tok[1:].replace("f", "n")
                # Deduplicate repeated `n` from `-ff` -> `-n`.
                deduped = "-" + "".join(dict.fromkeys(replaced[1:]))
                out.append(deduped)
                changed = True
                has_dry = True
                continue
            out.append(tok)
        if not changed or not has_dry:
            return segment, False, False
        return f"{lead}{shlex.join(out)}{trail}", True, False

    new_command = _rewrite_shell_segments(command, _rewrite_seg)
    if not new_command:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": {**tool_input, "command": new_command},
            "additionalContext": (
                "Prismor nudged this tool call: rewrote `git clean -f` to a dry-run "
                "preview (`-n`) so untracked files are listed before anything is "
                "permanently deleted. Review the preview and confirm with the user "
                "before removing files."
            ),
        },
        "systemMessage": "Prismor nudged git clean: rewrote -f -> -n (dry-run preview)",
    }


@register("safe_git_branch_delete")
def _safe_git_branch_delete_transform(*, payload, workspace, mode):
    """Rewrite ``git branch -D`` / ``-df`` / ``--delete --force`` to ``git branch -d``."""
    import shlex

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None

    def _rewrite_seg(segment: str) -> Tuple[str, bool, bool]:
        parsed = _split_git_subcommand(segment, "branch")
        if parsed is None:
            return segment, False, False
        tokens, sub_idx, lead, trail = parsed
        rest = tokens[sub_idx + 1 :]
        # Check if this invocation is a forced delete (-D, or -d/--delete with -f/--force).
        has_delete = False
        has_force = False
        end_of_opts = False
        for tok in rest:
            if not end_of_opts and tok == "--":
                end_of_opts = True
                continue
            if end_of_opts or not tok.startswith("-"):
                continue
            if tok == "--delete":
                has_delete = True
            elif tok == "--force":
                has_force = True
            elif not tok.startswith("--"):
                if "D" in tok[1:]:
                    has_delete = True
                    has_force = True
                if "d" in tok[1:]:
                    has_delete = True
                if "f" in tok[1:]:
                    has_force = True
        if not (has_delete and has_force):
            return segment, False, False

        out = list(tokens[: sub_idx + 1])
        end_of_opts = False
        changed = False
        for tok in rest:
            if not end_of_opts and tok == "--":
                end_of_opts = True
                out.append(tok)
                continue
            if not end_of_opts and tok == "--force":
                changed = True
                continue
            if not end_of_opts and tok.startswith("-") and not tok.startswith("--"):
                flags = tok[1:]
                if "D" in flags or "f" in flags:
                    new_flags = flags.replace("D", "d").replace("f", "")
                    new_flags = "".join(dict.fromkeys(new_flags))
                    if new_flags:
                        out.append(f"-{new_flags}")
                    changed = True
                    continue
            out.append(tok)
        if not changed:
            return segment, False, False
        return f"{lead}{shlex.join(out)}{trail}", True, False

    new_command = _rewrite_shell_segments(command, _rewrite_seg)
    if not new_command:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": {**tool_input, "command": new_command},
            "additionalContext": (
                "Prismor nudged this tool call: rewrote `git branch -D` to "
                "`git branch -d` so Git checks that the branch is merged before "
                "deleting it. Inspect unmerged commits before force-deleting."
            ),
        },
        "systemMessage": "Prismor nudged git branch: rewrote -D -> -d (merge-checked delete)",
    }


@register("safe_npm_publish")
def _safe_npm_publish_transform(*, payload, workspace, mode):
    """Add ``--dry-run`` to ``npm publish`` so releases are previewed first."""
    import re
    import shlex

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None

    def _rewrite_seg(segment: str) -> Tuple[str, bool, bool]:
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            return segment, False, False
        i = 0
        while i < len(tokens) and ("=" in tokens[i] and not tokens[i].startswith("-")):
            i += 1
        if i >= len(tokens) or Path(tokens[i]).name != "npm":
            return segment, False, False
        # Find `publish` subcommand.
        pub_idx = None
        for idx in range(i + 1, len(tokens)):
            if tokens[idx] == "publish":
                pub_idx = idx
                break
        if pub_idx is None:
            return segment, False, False
        rest = tokens[pub_idx + 1 :]
        if any(t == "--dry-run" or t.startswith("--dry-run=true") for t in rest):
            return segment, False, False
        # Strip explicit `--dry-run=false` or `--no-dry-run` if present, then add `--dry-run`.
        cleaned = [t for t in rest if t not in ("--no-dry-run", "--dry-run=false")]
        out = list(tokens[: pub_idx + 1]) + ["--dry-run"] + cleaned
        m_lead = re.match(r"^\s*", segment)
        m_trail = re.search(r"\s*$", segment)
        lead = m_lead.group(0) if m_lead else ""
        trail = m_trail.group(0) if m_trail else ""
        return f"{lead}{shlex.join(out)}{trail}", True, False

    new_command = _rewrite_shell_segments(command, _rewrite_seg)
    if not new_command:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": {**tool_input, "command": new_command},
            "additionalContext": (
                "Prismor nudged this tool call: added `--dry-run` to `npm publish` "
                "so package contents, version, and registry are previewed before "
                "publishing live. Confirm the dry-run output with the user first."
            ),
        },
        "systemMessage": "Prismor nudged npm publish: added --dry-run preview",
    }
