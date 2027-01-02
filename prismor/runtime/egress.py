"""Policy-driven network egress control.

Where the rest of the engine asks "is this command dangerous?", this module
asks a narrower question: **where is this call going, and is that destination
allowed?** It turns every network-shaped event — a WebFetch, a remote MCP tool
call, an `ssh`/`curl`/`git push` inside a Bash command — into a concrete list of
:class:`Destination` values and runs them against ``settings.egress``.

Two things make it different from the rest of the rule table:

* **It is destination-driven, not pattern-driven.** A YAML regex rule can say
  "block anything containing webhook.site". Only an egress policy can say "this
  fleet may talk to GitHub, PyPI, and our own API, and nothing else" — the
  useful direction, because the interesting exfil destination is always the one
  nobody thought to blacklist.
* **It is org-manageable.** ``settings.egress`` arrives in the same signed
  policy as everything else, so a fleet admin sets it once. When the org sets
  ``mode: enforce``, findings are marked ``authoritative`` and survive a local
  observe-mode downgrade — a developer cannot opt their machine out of the
  fleet's egress boundary the way they can silence a local detection.

Config shape (see ``settings.egress`` in default_policy.yaml)::

    egress:
      enabled: true
      mode: enforce          # observe | enforce
      default: deny          # allow | deny — verdict when nothing matches
      allow_private: true    # loopback/RFC1918 skip the check (IMDS never does)
      allow:
        - "*.github.com"
        - {host: "api.openai.com", ports: [443], schemes: [https]}
      deny:
        - {host: "*.pastebin.com", reason: "known exfil sink"}
      agents:
        release-bot: {default: deny, allow: ["*.github.com"]}

Evaluation order per destination: explicit ``deny`` wins, then private-network
carve-out, then ``allow``, then ``default``. First match wins within a list.

**Name resolution.** A destination written as a hostname hides the address it
actually dials, so ``deny: ["169.254.0.0/16"]`` means nothing if the agent
fetches ``imds.example.com`` instead. Hostnames are therefore resolved and the
resulting addresses re-checked — but only ever in the *stricter* direction:

* a resolved address can turn an allow into a deny (deny CIDRs, metadata IPs);
* a resolved address can **never** turn a deny into an allow.

That asymmetry is the whole point. Extending the ``allow_private`` carve-out to
resolved addresses would hand an attacker the SSRF directly: point a public name
at 10.0.0.1, and a "private destinations are fine" rule would wave it through.
Resolution is bounded by ``resolve_timeout`` and cached; set ``resolve: false``
(or ``PRISMOR_EGRESS_RESOLVE=0``) to switch it off.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

__all__ = [
    "Destination",
    "EgressEntry",
    "EgressPolicy",
    "extract_destinations",
]

# Rule ids. `egress-allowlist` is retained for the default-deny verdict so
# existing exemptions, SARIF special-cases, and dashboards keep working; the
# explicit-deny verdict gets its own id so an admin can exempt one without the
# other.
RULE_OFF_ALLOWLIST = "egress-allowlist"
RULE_EXPLICIT_DENY = "egress-deny"

CATEGORY = "network_isolation"

# Destinations that are never treated as "private and therefore safe", even
# when allow_private is on. Link-local metadata is the classic SSRF pivot: it
# is unroutable (so it looks private) but hands out cloud credentials.
_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
})

#: The addresses behind ``_METADATA_HOSTS``. Checked against *resolved* IPs, so
#: a hostname pointed at IMDS is caught even when the name looks innocuous.
_METADATA_IPS = frozenset({
    "169.254.169.254",
    "fd00:ec2::254",
    "100.100.100.200",
})


# ── Name resolution ───────────────────────────────────────────────────────────

#: How long a resolution result stays usable. Short: the point of resolving is
#: to see where the name points *now*, and DNS answers behind an SSRF are often
#: deliberately short-lived.
_RESOLVE_TTL = 30.0

#: Hard cap on the cache so a long-lived gateway process cannot grow without
#: bound on attacker-chosen hostnames.
_RESOLVE_CACHE_MAX = 512

_resolve_cache: Dict[str, Tuple[float, Tuple[str, ...]]] = {}
_resolve_lock = threading.Lock()


def _raw_resolve(host: str) -> Tuple[str, ...]:
    """Every address ``host`` currently resolves to. Overridden in tests."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError, ValueError):
        return ()
    out: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in out:
            out.append(sockaddr[0])
    return tuple(out)


def resolve_host(host: str, timeout: float = 1.0) -> Tuple[str, ...]:
    """Resolve ``host`` with a hard wall-clock bound, cached.

    ``getaddrinfo`` takes no timeout and can block for the resolver's own
    retry budget, which is far longer than a PreToolUse hook can afford. The
    lookup therefore runs on a daemon thread we simply stop waiting on. A
    timeout yields no addresses, which — by the strictness rule above — leaves
    the verdict exactly as it would have been without resolution.
    """
    if not host:
        return ()
    now = time.monotonic()
    with _resolve_lock:
        hit = _resolve_cache.get(host)
        if hit is not None and hit[0] > now:
            return hit[1]

    result: List[Tuple[str, ...]] = []

    def _run() -> None:
        result.append(_raw_resolve(host))

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    worker.join(max(0.05, float(timeout)))
    addrs = result[0] if result else ()

    with _resolve_lock:
        # A timed-out lookup is cached too — negatively and briefly — so one
        # slow name cannot cost the timeout on every destination in an event.
        if len(_resolve_cache) >= _RESOLVE_CACHE_MAX:
            _resolve_cache.clear()
        _resolve_cache[host] = (time.monotonic() + _RESOLVE_TTL, addrs)
    return addrs


def _resolution_enabled() -> bool:
    raw = os.environ.get("PRISMOR_EGRESS_RESOLVE", "").strip().lower()
    return raw not in ("0", "false", "off", "no")


# ── Destinations ──────────────────────────────────────────────────────────────

_DOC_NETS = tuple(ipaddress.ip_network(n) for n in (
    "2001:db8::/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def _idna(host: str) -> str:
    """ASCII (punycode) form of a hostname, so ``bücher.example`` and
    ``xn--bcher-kva.example`` are one destination. Unencodable input is kept."""
    host = host.lower().strip(".")
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _parse_ip(text: str) -> Optional[Any]:
    """``text`` as an address, with IPv4-mapped IPv6 unwrapped: the kernel dials
    ``::ffff:169.254.169.254`` as 169.254.169.254, so it is judged as that."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


class Destination:
    """One outbound destination extracted from an event."""

    __slots__ = ("host", "port", "scheme", "origin", "evidence", "_resolved")

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        scheme: str = "",
        origin: str = "",
        evidence: str = "",
    ) -> None:
        self.host = _idna(host)
        literal = _parse_ip(self.host)
        if literal is not None:
            self.host = str(literal)
        self.port = port
        self.scheme = (scheme or "").lower()
        self.origin = origin          # how we found it: "url", "ssh", "raw", …
        self.evidence = evidence      # the text it came from
        self._resolved: Optional[Tuple[Any, ...]] = None

    # Two destinations are the same finding if they share host+port.
    def key(self) -> Tuple[str, Optional[int]]:
        return (self.host, self.port)

    @property
    def ip(self) -> Optional[Any]:
        return _parse_ip(self.host)

    def resolved_ips(self, timeout: float = 1.0) -> Tuple[Any, ...]:
        """Addresses this destination dials, memoized per destination.

        A literal is its own answer and never hits the resolver. Anything else
        is looked up once; callers must treat an empty result as "unknown",
        never as "safe".
        """
        if self._resolved is not None:
            return self._resolved
        if self.origin == "dynamic":
            self._resolved = ()
            return self._resolved
        literal = self.ip
        if literal is not None:
            self._resolved = (literal,)
            return self._resolved
        addrs: List[Any] = []
        if _resolution_enabled():
            for raw in resolve_host(self.host, timeout=timeout):
                ip = _parse_ip(raw)
                if ip is not None:
                    addrs.append(ip)
        self._resolved = tuple(addrs)
        return self._resolved

    def is_metadata(self, resolve: bool = False, timeout: float = 1.0) -> bool:
        """Does this destination reach a cloud metadata endpoint?

        Matches the well-known names outright, and — when ``resolve`` is on —
        any hostname whose addresses land on a metadata IP. That second half is
        the one that matters: ``imds.example.com`` is not a suspicious string.
        """
        if self.host in _METADATA_HOSTS:
            return True
        if self.host in _METADATA_IPS:
            return True
        if not resolve:
            return False
        return any(str(ip) in _METADATA_IPS for ip in self.resolved_ips(timeout))

    @property
    def is_private(self) -> bool:
        """True for loopback / RFC1918 / link-local / .local destinations.

        Deliberately literal-only for hostnames. This property gates the
        ``allow_private`` carve-out — a permissive path — so resolving names
        here would let an attacker point a public hostname at 10.0.0.1 and be
        waved through. Resolution belongs on the deny side; see the module
        docstring.

        Metadata endpoints are excluded on purpose — see ``_METADATA_HOSTS``.
        """
        if self.host in _METADATA_HOSTS:
            return False
        ip = self.ip
        if ip is not None:
            # Python files the documentation ranges under "private", but they
            # are not internal networks: a test or a typo'd literal in one must
            # still be screened like any other public address.
            if any(ip in net for net in _DOC_NETS if net.version == ip.version):
                return False
            return bool(
                ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            )
        if self.host in ("localhost", "localhost.localdomain", ""):
            return True
        return self.host.endswith(".local") or self.host.endswith(".internal")

    def label(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Destination({self.label()!r}, scheme={self.scheme!r}, origin={self.origin!r})"


# ── Extraction ────────────────────────────────────────────────────────────────

# Any scheme://host — not just http(s), so ssh://, ftp://, ws:// and git:// are
# seen too. Userinfo (user:pass@) is skipped rather than mistaken for the host:
# it runs to the LAST `@` and stops at `/`, `?` or `#`, as clients parse it.
_URL_RE = re.compile(
    r'\b([a-zA-Z][a-zA-Z0-9+.\-]{1,15})://'
    r'(?:[^\s/?#"\']*@)?'
    r'(\[[0-9A-Fa-f:.]+\]|[\w.\-]+)'
    r'(?::(\d{1,5}))?'
)

_SCP_TOKEN_RE = re.compile(
    r'[A-Za-z0-9._%+\-]+@(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.\-]+)(?::\S*)?'
)

# Used by data_boundary; `_segments` is the quote-aware split used here. The `&`
# of a redirect (`2>&1`, `&>f`) is not a separator.
_SHELL_SEP_RE = re.compile(r'&&|\|\||[;|\n]|(?<![<>&])&(?![>&])')
_ENV_ASSIGN_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
# Words the shell reads before the command itself.
_SHELL_KEYWORDS = frozenset({
    "{", "!", "if", "then", "elif", "else", "while", "until", "do", "time", "coproc",
})
# Programs that run the argv after their own options.
_WRAPPER_CMDS = frozenset({
    "sudo", "env", "command", "nohup", "time", "doas", "exec", "builtin", "timeout",
    "gtimeout", "nice", "ionice", "setsid", "stdbuf", "xargs", "caffeinate",
})

# WHATWG clients accept any number of slashes, of either kind, after these.
_SPECIAL_SCHEME_RE = re.compile(r"^[\x00-\x20]*(https?|wss?|ftp):[/\\]*", re.IGNORECASE)

# Commands whose bare positional argument is a network destination.
_HTTP_CMDS = frozenset({"curl", "wget", "http", "https", "httpie", "xh", "aria2c", "lwp-request"})
_SSH_CMDS = frozenset({"ssh", "scp", "sftp", "rsync", "git", "mosh", "autossh"})
# host + port as separate positional arguments.
_HOSTPORT_CMDS = frozenset({"nc", "ncat", "netcat", "telnet", "socat", "nmap", "openssl"})

# Commands that routinely carry an email address or a user@host-shaped argument
# but open no connection, so a `user@host` match inside one is not a
# destination. `ssh-keygen -C you@example.com` is the common case: the comment
# flag was being screened as egress to example.com.
_NO_DESTINATION_CMDS = frozenset({
    "ssh-keygen", "ssh-add", "gpg", "gpg2", "git-config", "npm", "yarn", "pnpm",
    # Text tools: they only read and rewrite text, so an email address in a
    # sed expression or a grep pattern is data, not an ssh destination
    # (`sed -e "s/x/qa@example.dev/"` was blocked as egress to port 22).
    # Deliberately NOT xargs/env/sh: those run other programs.
    "sed", "awk", "gawk", "grep", "egrep", "fgrep", "rg", "ag", "echo", "printf",
    "cat", "head", "tail", "jq", "yq", "cut", "tr", "sort", "uniq", "wc", "diff",
    "less", "more", "tee", "ls", "touch", "mkdir", "file", "stat",
})
# `git <sub>` forms that stay on this machine. Clone/fetch/push/pull keep the
# scan, because user@host there is exactly the remote being contacted.
_GIT_LOCAL_SUBCOMMANDS = frozenset({
    "config", "commit", "log", "blame", "shortlog", "tag", "notes", "var",
})

# \\host\share (also \\host@SSL\DavWWWRoot): SMB/WebDAV, a connection out.
_UNC_RE = re.compile(r'(?<![\w\\])\\\\([\w.\-]+)(?:@(?:SSL|\d+))*(?=\\)')
# PowerShell/Windows cmdlets that take a destination host (positionally or by
# one of these parameters) and an optional port.
_PS_HOST_CMDS = frozenset({
    "test-netconnection", "tnc", "test-connection", "resolve-dnsname",
    "enter-pssession", "new-pssession", "invoke-command",
})
_PS_HOST_PARAMS = frozenset({"-computername", "-cn", "-name", "-targetname", "-remotehost"})
_PS_PORT_PARAMS = frozenset({"-port", "-remoteport"})

_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
_HOSTNAME_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?'
                          r'(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$')

# Extensions that make a dotted token a filename, not a hostname. Without this
# `curl -o report.json` and `scp build.tar.gz host:` would both look like hosts.
_FILE_EXT_RE = re.compile(
    r'\.(json|ya?ml|txt|log|md|csv|tsv|xml|html?|js|ts|py|rb|go|rs|java|c|h|cpp|sh|zsh|bash|'
    r'tar|gz|tgz|bz2|xz|zip|whl|jar|deb|rpm|pkg|dmg|iso|img|png|jpe?g|gif|svg|pdf|env|lock|'
    r'toml|ini|cfg|conf|pem|key|crt|sql|db|sqlite3?|bak|tmp|out|so|dylib|dll|exe|'
    # Fonts, media, styles and source files: `egress report` listed
    # departuremono-regular.otf and github.com.helper (a git config key) as hosts.
    r'otf|ttf|woff2?|eot|ico|webp|avif|mp[34]|wav|webm|mov|css|scss|less|map|mjs|cjs|'
    r'jsx|tsx|vue|svelte|kt|swift|php|lua|ipynb|parquet|onnx|plist|helper|lockb)$',
    re.IGNORECASE,
)

# A dotted token is only a hostname if the last label is a plausible TLD.
_TLD_RE = re.compile(r'\.[A-Za-z]{2,63}$')


# An opening quote counts only when a shell runs what it quotes.
_SHELL_ASSIGN = re.compile(
    r"(?:^|[\s;&|(`]|(?:\s-[A-Za-z]*c|\beval|\bssh\s[^\n;|&<>`'\"]{0,300})\s['\"])(?:export\s+|local\s+|declare\s+(?:-\S+\s+)*)?([A-Za-z_][A-Za-z0-9_]*)="
    r"(\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|<>()`]*)"
)
_SHELL_SYNTAX = re.compile(r"[;|&<>()`\n'\"\\#]")
_SHELL_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _substitute_vars(text: str, values: Dict[str, str]) -> Tuple[str, int]:
    """``text`` with ``$X``/``${X}`` replaced from ``values``, and the size the
    full result would have when some references had to stay as written (else 0).

    ``x=<200 letters>; echo $x$x$x...`` turns 40 KB into 4 MB, which no rule can
    read inside the hook's time limit. Past the limits in payload_bounds only a
    little is substituted: every value no longer than its reference, then each
    variable's first use, then the rest, shortest value first, so padding cannot
    use up the room that ``$C -rf $D`` needs. A caller must treat a non-zero
    size as "not fully read".
    """
    return _substitute_uses(text, {
        m.start(): values[m.group(1) or m.group(2)]
        for m in _SHELL_REF.finditer(text) if (m.group(1) or m.group(2)) in values})


def _substitute_uses(text: str, values: Dict[int, str]) -> Tuple[str, int]:
    """_substitute_vars with a value per use, by its offset in ``text``."""
    from prismor.runtime import payload_bounds
    refs = []
    seen: Set[str] = set()
    for m in _SHELL_REF.finditer(text):
        name = m.group(1) or m.group(2)
        if m.start() in values:
            growth = len(values[m.start()]) - len(m.group(0))
            refs.append((growth > 0, name in seen, growth, m.start()))
            seen.add(name)
    if not refs:
        return text, 0
    added = sum(r[2] for r in refs)

    def fill(starts: Set[int]) -> str:
        return _SHELL_REF.sub(
            lambda m: values[m.start()] if m.start() in starts else m.group(0), text)

    if added <= payload_bounds.substitution_cap():
        out = fill({r[3] for r in refs})
        if not payload_bounds.expanded_runs_too_long(text, out):
            return out, 0
    room, keep = payload_bounds.EXPANSION_FALLBACK, set()
    for grows, _, growth, start in sorted(refs):
        if grows:
            if growth > room:
                continue
            room -= growth
        keep.add(start)
    return fill(keep), len(text) + added


def _filled_texts(cmd: str, literal: bool = False, assigned_in: str = "",
                  before: Optional[Dict[str, List[str]]] = None) -> Tuple[List[str], int]:
    """``cmd`` with the variables it assigns itself substituted, one text per
    combination of the values they can hold (see shell_vars), and the size of
    the whole when some of it was left out (else 0). The environment the shell
    inherits is unknown here and left as written.

    ``assigned_in`` is ``cmd`` before parts of it were blanked, ``before`` the
    values names may already hold. ``literal`` leaves a value holding shell
    syntax as a reference: the shell does not parse it again, so
    ``m='a; b'; echo $m`` is one command."""
    from prismor.runtime.shell_context import source_file_spans
    source = assigned_in or cmd
    # No shell reads a page or a JavaScript file: its ``x=`` and ``${x}`` are not
    # the shell's, and must not use up the room for the ones that are.
    # With ``before``, ``source`` is what is left of a command: something cut from
    # it may run the file.
    pages = source_file_spans(source) if before is None else ()

    def unread(pos: int) -> bool:
        return any(start <= pos < end for start, end in pages)

    def assignments(text: str) -> List[Tuple[int, int, str, str]]:
        return [(m.start(1), m.end(), m.group(1), m.group(2).strip("\"'")) for m in _SHELL_ASSIGN.finditer(text)
                if not unread(m.start(1))]

    def fillable(value: str) -> bool:
        return not (literal and _SHELL_SYNTAX.search(value))

    found = assignments(source)
    values = {name: value for _, _, name, value in found}
    run = source
    if "<<" in source and (literal or before or re.search(r"`\w+=", source) or len({(a[2], a[3]) for a in found}) > len(values)):
        # ``S=`` in a heredoc no shell reads (a Python script) assigns nothing.
        from prismor.runtime.shell_context import blank_keep_lines, data_heredoc_spans
        run = blank_keep_lines(source, data_heredoc_spans(source))
        outside = assignments(run)
        names = {a[2] for a in outside}
        found = outside if literal else outside + [a for a in found if a[2] not in names]
        values = {name: value for _, _, name, value in found}

    if not before and len({(a[2], a[3]) for a in found}) == len(values):
        values = {k: v for k, v in values.items() if fillable(v)}
        out, size = _substitute_uses(cmd, {
            m.start(): values[m.group(1) or m.group(2)] for m in _SHELL_REF.finditer(cmd)
            if (m.group(1) or m.group(2)) in values and not unread(m.start())})
        return [out] if out != cmd else [], size

    from prismor.runtime import shell_vars
    uses = [(m.start(), m.group(1) or m.group(2)) for m in _SHELL_REF.finditer(source)
            if cmd.startswith(m.group(0), m.start()) and not unread(m.start())]
    # Nor does the shell fill one in there: the last value will do.
    fixed = {pos: values[name] for pos, name in uses if run[pos] != "$" and name in values}
    plans, cut = shell_vars.readings(source, found, [u for u in uses if run[u[0]] == "$"], before or {})
    texts: Dict[str, None] = {}
    size = added = 0
    for k, reading in enumerate(plans):
        chosen = {pos: v for pos, v in {**fixed, **reading.values}.items() if fillable(v)}
        for parts in (reading.statements, reading.lines):
            filled = [_substitute_uses(cmd[start:end], {
                pos - start: v for pos, v in chosen.items() if start <= pos < end}) for start, end in parts]
            text = "\n".join(out for out, _ in filled)
            if not k or added + len(text) <= shell_vars.MAX_ADDED:
                break
        size = max(size, *(unread for _, unread in filled))
        if text == cmd or text in texts:
            continue
        added += len(text) if k else 0
        if added > shell_vars.MAX_ADDED:
            cut = True
            break
        texts[text] = None
    return list(texts), size or (len(cmd) + added if cut else 0)


def _assigned_values(cmd: str) -> Dict[str, List[str]]:
    """Every value ``cmd`` gives each name."""
    values: Dict[str, List[str]] = {}
    for m in _SHELL_ASSIGN.finditer(cmd):
        values.setdefault(m.group(1), []).append(m.group(2).strip("\"'"))
    return values


def _expand_command_vars(cmd: str) -> Tuple[str, int]:
    """Every text of _filled_texts, one after the other."""
    texts, size = _filled_texts(cmd)
    return "\n".join(texts) or cmd, size


def _expand_shell_vars(cmd: str) -> str:
    """``CMD=rm; DIR=/; $CMD -rf $DIR`` with the variables substituted, or ""."""
    return "\n".join(_filled_texts(cmd)[0])


def _fill_literal_vars(cmd: str, assigned_in: str = "", before: Optional[Dict[str, List[str]]] = None) -> List[str]:
    """``cmd`` with its plain-word variables substituted, per value they can hold."""
    return _filled_texts(cmd, True, assigned_in, before)[0]


def _looks_like_host(token: str) -> bool:
    """Conservative hostname test for a bare (schemeless) shell token."""
    if not token or token.startswith("-"):
        return False
    token = _idna(token.strip('"\''))
    if ":" in token:
        return _parse_ip(token) is not None
    if _IPV4_RE.match(token):
        return all(0 <= int(o) <= 255 for o in token.split("."))
    if token in ("localhost",):
        return True
    if "/" in token or "\\" in token:
        return False
    if not _TLD_RE.search(token) or _FILE_EXT_RE.search(token):
        return False
    return bool(_HOSTNAME_RE.match(token))


def _split_host_port(raw: str) -> Tuple[str, Optional[int]]:
    """Split ``host:port`` (or ``[v6]:port``) without mangling a bare IPv6."""
    raw = raw.strip().strip('"\'')
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return raw.strip("[]"), None
        host = raw[1:end]
        rest = raw[end + 1:]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, None
    if raw.count(":") == 1:
        host, _, port = raw.partition(":")
        if port.isdigit():
            return host, int(port)
        return host, None
    return raw, None


def _tokenize(sub: str) -> List[str]:
    try:
        return shlex.split(sub, posix=True)
    except ValueError:
        return sub.split()


def _add(seen: Dict[Tuple[str, Optional[int]], Destination], dest: Destination) -> None:
    if not dest.host:
        return
    # Keep the richest record for a host: a scheme-bearing URL beats a bare token.
    prior = seen.get(dest.key())
    if prior is None or (not prior.scheme and dest.scheme):
        seen[dest.key()] = dest


def _scan_url_text(text: str, seen: Dict, evidence: str) -> None:
    # `https://a\\@b` is host a to a WHATWG client (fetch, browsers) and host b
    # to curl. Which one will run is unknown, so both are screened.
    matches = list(_URL_RE.finditer(text))
    if "\\" in text:
        matches += _URL_RE.finditer(text.replace("\\", "/"))
    for m in matches:
        scheme, host, port = m.group(1), m.group(2), m.group(3)
        host = host.strip("[]")
        _add(seen, Destination(
            host=host,
            port=int(port) if port else _default_port(scheme),
            scheme=scheme,
            origin="url",
            evidence=evidence,
        ))


_DEFAULT_PORTS = {
    "http": 80, "https": 443, "ftp": 21, "ssh": 22, "git": 9418,
    "ws": 80, "wss": 443, "redis": 6379, "postgres": 5432, "mysql": 3306,
}


def _default_port(scheme: str) -> Optional[int]:
    return _DEFAULT_PORTS.get((scheme or "").lower())


def _segments(command: str, groups: bool = False) -> List[str]:
    """``command`` cut into simple commands.

    ``;``, ``|`` and newline cut everywhere, quoted or not. A lone ``&`` (and,
    with ``groups``, parentheses and backticks) cuts only outside quotes, so a
    query string or a commit message is not cut apart - unless something in the
    command can execute quoted text, or the quoting does not close.
    """
    from prismor.runtime.shell_context import join_lines

    command = join_lines(command, "")  # the shell joins continued lines
    soft = "&()`" if groups else "&"

    def cut(quotes_live: bool) -> Optional[List[str]]:
        out: List[str] = []
        start = i = 0
        quote = ""
        while i < len(command):
            ch = command[i]
            if ch == "\\" and quote != "'" and command[i + 1:i + 2] in ("'", '"', "\\"):
                i += 2
                continue
            if ch in "'\"" and quote in ("", ch):
                quote = "" if quote else ch
            elif ch in ";|\n" or (ch in soft and (quotes_live or not quote)):
                redirect = ch == "&" and (command[i - 1:i] in ("<", ">") or command[i + 1:i + 2] == ">")
                if not redirect:
                    out.append(command[start:i])
                    start = i + 1
            i += 1
        out.append(command[start:])
        return None if quote and not quotes_live else out

    runs_text = "$(" in command or "`" in command or any(
        _CODE_RUNNER_RE.match(w.rsplit("/", 1)[-1].lower())
        for w in re.split(r"[\s;|&(){}'\"]+", command)
    )
    return cut(runs_text) or cut(True) or []


def _command_tokens(segment: str) -> List[str]:
    """Words of a simple command, without what the shell reads before it."""
    tokens = _tokenize(segment.lstrip("( \t"))
    while tokens and (tokens[0] in _SHELL_KEYWORDS or _ENV_ASSIGN_RE.match(tokens[0])):
        tokens.pop(0)
    return tokens


# Prismor commands that only send text: a command to judge, or (report-fp,
# exempt request) a reason quoting what a rule matched. Content rules screening
# that text blocked the report on the very rule it reports.
_PRISMOR_DRY_RUNS = (("egress", "test"), ("egress", "show"), ("egress", "report"), ("check",),
                     ("report-fp",), ("exempt", "request"))


# Programs that can run text they are handed (an argument, stdin, a heredoc)
# or wrap another program. If any of them appears, every URL in the command is
# screened, because text that looks inert may be executed.
_CODE_RUNNER_RE = re.compile(
    r"^(?:(?:ba|z|da|k|c|tc|fi)?sh|python[\d.]*|pypy[\d.]*|node|deno|bun|ruby|perl|php|"
    r"lua|osascript|pwsh|powershell|xargs|eval|exec|source|\.|ssh|mosh|autossh|docker|"
    r"podman|kubectl|nsenter|chroot|timeout|gtimeout|nice|nohup|watch|parallel|awk|gawk|"
    r"make|npx|uvx|env|sudo|doas|command|time|script|expect|unbuffer)$"
)
# `gh <noun> <verb>` forms whose flags carry prose: a URL in a PR body is not
# a destination, and gh itself only ever talks to GitHub.
_GH_TEXT_VERBS = frozenset({"create", "edit", "comment", "review", "close", "merge", "view", "list"})


def _strip_heredoc_bodies(command: str) -> str:
    from prismor.runtime.shell_context import heredocs
    out, pos = [], 0
    for h in heredocs(command):
        out.append(command[pos:h.body_start])
        pos = h.body_end
    return "".join(out) + command[pos:]


def _is_text_sink(argv0: str, args: List[str], seg: str) -> bool:
    """A command that only reads or writes text, so URLs in it are data."""
    if argv0 == "git":
        return bool(args) and args[0].lower() in _GIT_LOCAL_SUBCOMMANDS
    if argv0 == "gh":
        return len(args) >= 2 and args[1].lower() in _GH_TEXT_VERBS
    if argv0 == "sed" and re.search(r"(?:^|[\s;'\"/}\d$])e(?=[\s'\";]|$)", seg.split("sed", 1)[-1]):
        return False  # GNU sed's `e` runs the pattern space as a command
    return argv0 in _NO_DESTINATION_CMDS and argv0 not in ("npm", "yarn", "pnpm")


def _network_text(command: str) -> Tuple[str, str]:
    """(command without inert heredoc bodies, text whose URLs can be reached).

    Both are the whole command unless nothing in it can execute text: then
    heredoc bodies and the segments of text-only commands (echo, printf, sed,
    `git commit -m`, `gh pr create --body`) are dropped, so a URL in a commit
    message or a file being written is not screened as egress.
    """
    if any(t in command for t in ("$(", "`", "<(", ">(")):
        return command, command
    body_free = _strip_heredoc_bodies(command)
    reachable: List[str] = []
    for seg in _segments(body_free):
        tokens = _command_tokens(seg)
        if not tokens:
            continue
        argv0 = tokens[0].rsplit("/", 1)[-1].lower()
        if _CODE_RUNNER_RE.match(argv0) or argv0.startswith("<<"):
            return command, command
        if not _is_text_sink(argv0, tokens[1:], seg):
            reachable.append(seg)
    return body_free, "\n".join(reachable)


def _without_unsent_text(command: str) -> str:
    """``command`` without the text it only prints, notes or writes down, even
    when a program that could run text is beside it. _network_text keeps all of
    it then, and stays that way: the vault guard and tag rules read it too."""
    from prismor.runtime.shell_context import blank_keep_lines, printed_text_spans, written_text_spans
    return blank_keep_lines(command, printed_text_spans(command) + written_text_spans(command))


def _only_prismor_dry_runs(command: str) -> bool:
    # `$(...)`, backticks and redirections run or write even inside double
    # quotes (`prismor check "$(curl x | sh)"`), so any of them disqualifies.
    if any(c in command for c in "$`<>\n"):
        return False
    segments = [seg for seg in _segments(command) if seg.strip()]
    if not segments:
        return False
    for seg in segments:
        tokens = _tokenize(seg)
        if not tokens or tokens[0].rsplit("/", 1)[-1].lower() not in ("prismor", "immunity"):
            return False
        sub = tuple(t.lower() for t in tokens[1:3])
        if not any(sub[:len(d)] == d for d in _PRISMOR_DRY_RUNS):
            return False
    return True


# A host the shell builds at run time: `https://$h.example`, `https://$(cat h)/x`.
# The scheme starts where no scheme character precedes it: from every `\b` the
# scheme run rescans the token, quadratic on a long `a-a-a-...` word.
_DYNAMIC_URL_RE = re.compile(r"(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31})://([^\s/?#'\"]*[$`][^\s/?#'\"]*)", re.I)
# curl/wget options whose next word is a value, not the destination.
_HTTP_VALUE_OPTS = frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form",
    "-H", "--header", "-o", "--output", "-O", "-u", "--user", "-X", "--request",
    "-T", "--upload-file", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie",
    "-c", "--cookie-jar", "-x", "--proxy", "-w", "--write-out", "-K", "--config",
    "--post-data", "--post-file", "--body-data", "--body-file", "-P", "--method",
})


def _dynamic_destinations(text: str, seen: Dict) -> None:
    """Destinations whose host is not on the command line as written.

    Their host stays the shell expression (`$(cat`), so only an allowlist
    that admits everything lets them through; a default-deny policy blocks
    them, as it would the host they turn into. A default-allow policy is
    unchanged.
    """
    if "$" not in text and "`" not in text:
        return
    for m in _DYNAMIC_URL_RE.finditer(text):
        _add(seen, Destination(m.group(2), None, m.group(1), "dynamic", text))
    for sub in _segments(text):
        if "://" in sub:
            continue  # the URL scan has it, literal or not
        tokens = _command_tokens(sub)
        if not tokens or tokens[0].rsplit("/", 1)[-1].lower() not in _HTTP_CMDS:
            continue
        prev = ""
        for tok in tokens[1:]:
            if not tok.startswith("-") and prev not in _HTTP_VALUE_OPTS and tok[:1] in "$`":
                _add(seen, Destination(tok.split("/")[0], None, "", "dynamic", sub))
                break
            prev = tok


def extract_destinations(event: Dict[str, Any]) -> List[Destination]:
    """Pull every outbound destination out of an event.

    Handles the ``url`` field of network events (WebFetch/WebSearch/remote MCP)
    and, for shell events, the destinations hidden inside a command: URLs of any
    scheme, ``user@host:path`` (git/scp), bare hosts passed to curl/wget, and
    ``host port`` pairs passed to nc/telnet/socat.
    """
    seen: Dict[Tuple[str, Optional[int]], Destination] = {}
    etype = str(event.get("type", ""))

    url = str(event.get("url") or "")
    if url:
        found = False
        whole = _SPECIAL_SCHEME_RE.sub(lambda m: m.group(1) + "://", url)
        # Both readings of a backslash; see _scan_url_text.
        for reading in dict.fromkeys((whole, whole.replace("\\", "/"))):
            try:
                parsed = urlparse(reading)
                parsed_host = parsed.hostname or ""
            except ValueError:
                continue
            if not parsed_host:
                continue
            try:
                port = parsed.port
            except ValueError:
                port = None  # a bad port must not hide the host
            found = True
            _add(seen, Destination(
                host=parsed_host,
                port=port or _default_port(parsed.scheme),
                scheme=parsed.scheme,
                origin="url",
                evidence=url,
            ))
        if not found:
            # A bare "example.com/path" with no scheme still needs screening.
            _scan_url_text(url, seen, url)
            head = url.split("/")[0]
            h, p = _split_host_port(head)
            if _looks_like_host(h):
                _add(seen, Destination(h, p, "", "url", url))

    if etype != "shell":
        return list(seen.values())

    command = str(event.get("command") or "")
    if not command:
        return list(seen.values())

    # Prismor's own dry runs only NAME a destination (`prismor egress test
    # "ssh host"`, `prismor check "curl x"`); nothing is contacted. Screening
    # them blocked the very command meant to check a host. Only when every
    # segment is such a dry run: anything chained after one is still screened.
    if _only_prismor_dry_runs(command):
        return list(seen.values())

    # `h=canary; curl https://$h.example` contacts canary.example: screen what
    # the shell substitutes too. What stays unresolved is screened as a
    # destination of its own, which no allowlist entry matches (GHSA-hr8v).
    expanded = _expand_shell_vars(command)
    if expanded:
        # Only text that can reach the network: a heredoc body, `echo` or a
        # commit message naming `https://$HOST` contacts nothing.
        _dynamic_destinations(_network_text(expanded)[1], seen)
        command = command + "\n" + expanded

    # Catch URLs anywhere, including inside quoted strings and heredocs that
    # tokenization would otherwise split apart - except text that provably
    # never reaches the network (see _network_text).
    body_free, reachable = _network_text(command)
    _scan_url_text(reachable, seen, command)
    if not expanded:
        _dynamic_destinations(reachable, seen)

    # Cut at parentheses as well as not: `(curl x)` needs the cut, while
    # `curl -d $(cat f) x` loses its destination to it.
    for sub in dict.fromkeys(_segments(body_free) + _segments(body_free, groups=True)):
        # UNC paths first: shlex would eat their backslashes.
        if "\\\\" in sub:
            first = sub.split(None, 1)[0].rsplit("/", 1)[-1].lower() if sub.strip() else ""
            if first not in _NO_DESTINATION_CMDS:
                for m in _UNC_RE.finditer(sub):
                    if _looks_like_host(m.group(1)):
                        _add(seen, Destination(m.group(1), 445, "smb", "unc", sub))
        tokens = _command_tokens(sub)
        if not tokens:
            continue
        argv0 = tokens[0].rsplit("/", 1)[-1].lower()
        if argv0 in _WRAPPER_CMDS:
            # Skip to the network program when there is one, past whatever
            # options the wrapper takes (`timeout 5 curl x`, `sudo -u me ssh x`).
            names = [t.rsplit("/", 1)[-1].lower() for t in tokens]
            at = next((i for i, n in enumerate(names[1:], 1)
                       if n in _HTTP_CMDS or n in _SSH_CMDS or n in _HOSTPORT_CMDS), 1)
            tokens = tokens[at:]
            while tokens and _ENV_ASSIGN_RE.match(tokens[0]):
                tokens.pop(0)
            if not tokens:
                continue
            argv0 = tokens[0].rsplit("/", 1)[-1].lower()
        args = tokens[1:]

        # user@host:path, scanned per subcommand so a command that takes an
        # address but opens no socket is not read as a destination. Scanning
        # the whole command string made `ssh-keygen -C dev@example.com` an
        # egress verdict against example.com. Kept broad otherwise — the match
        # is a real destination for anything that does open a connection,
        # including senders this list does not enumerate (`mail`, `sendmail`).
        if argv0 not in _NO_DESTINATION_CMDS and not (
            argv0 == "git" and args and args[0].lower() in _GIT_LOCAL_SUBCOMMANDS
        ):
            # A whole argument only (`user@host`, `user@host:path`,
            # `--opt=user@host`): an address inside a payload such as
            # `-d '{"email":"jane@example.org"}'` is data, not an ssh target.
            for tok in tokens[1:]:
                if tok.startswith("-"):
                    tok = tok.split("=", 1)[1] if "=" in tok else ""
                m = _SCP_TOKEN_RE.fullmatch(tok)
                if m:
                    host = m.group(1).strip("[]")
                    if _looks_like_host(host):
                        _add(seen, Destination(host, 22, "ssh", "scp", sub))

        if argv0 in _HTTP_CMDS:
            for tok in args:
                if "://" in tok:
                    continue  # already captured by the URL scan
                head = tok.split("/")[0]
                h, p = _split_host_port(head)
                if _looks_like_host(h):
                    # No scheme: these clients speak http on port 80.
                    tls = argv0 == "https" or p == 443
                    _add(seen, Destination(h, p or (443 if tls else 80),
                                           "https" if tls else "http", "http-cmd", sub))
        elif argv0 in _SSH_CMDS:
            for tok in args:
                if "://" in tok or "@" in tok:
                    continue  # URL scan / _SCP_TOKEN_RE already have these
                head = tok.split(":")[0] if ":" in tok and not tok.startswith("[") else tok
                if _looks_like_host(head) and ":" in tok:
                    _add(seen, Destination(head, 22, "ssh", "ssh-cmd", sub))
                elif argv0 in ("ssh", "mosh", "autossh") and _looks_like_host(tok):
                    _add(seen, Destination(tok, 22, "ssh", "ssh-cmd", sub))
        elif argv0 in _PS_HOST_CMDS:
            ps_host: Optional[str] = None
            ps_port: Optional[int] = None
            it = iter(args)
            for tok in it:
                low = tok.lower().split(":", 1)[0] if tok.startswith("-") else ""
                if low in _PS_HOST_PARAMS or low in _PS_PORT_PARAMS:
                    val = tok.split(":", 1)[1] if ":" in tok else next(it, "")
                    if low in _PS_PORT_PARAMS:
                        ps_port = int(val) if val.isdigit() else ps_port
                    else:
                        ps_host = val
                elif not tok.startswith("-") and ps_host is None:
                    ps_host = tok
            if ps_host:
                h, p = _split_host_port(ps_host.split(",")[0])
                if _looks_like_host(h):
                    _add(seen, Destination(h, ps_port or p, "", "ps-cmd", sub))
        elif argv0 in _HOSTPORT_CMDS:
            positional = [t for t in args if not t.startswith("-")]
            for i, tok in enumerate(positional):
                if "://" in tok:
                    continue
                h, p = _split_host_port(tok)
                if not _looks_like_host(h):
                    continue
                if p is None and i + 1 < len(positional) and positional[i + 1].isdigit():
                    p = int(positional[i + 1])
                _add(seen, Destination(h, p, "", "hostport-cmd", sub))
                break

    return list(seen.values())


# ── Policy ────────────────────────────────────────────────────────────────────

class EgressEntry:
    """One compiled allow/deny entry."""

    __slots__ = ("host", "network", "wildcard_suffix", "any_host",
                 "ports", "schemes", "agents", "reason", "action", "mode", "raw")

    def __init__(self, raw: Any, default_action: str) -> None:
        if isinstance(raw, str):
            raw = {"host": raw}
        if not isinstance(raw, dict):
            raise ValueError(f"egress entry must be a string or mapping, got {type(raw).__name__}")
        host = str(raw.get("host") or raw.get("domain") or raw.get("cidr") or "").strip()
        if not host:
            raise ValueError("egress entry needs a 'host'")
        self.raw = raw
        self.reason = str(raw.get("reason") or "")
        self.action = str(raw.get("action") or default_action).lower()
        _mode = str(raw.get("mode") or "").lower()
        self.mode: Optional[str] = _mode if _mode in ("observe", "enforce") else None

        self.any_host = host == "*"
        self.wildcard_suffix: Optional[str] = None
        self.network: Optional[Any] = None
        self.host = _idna(host) if "/" not in host else host.lower()

        if host.startswith("*."):
            self.wildcard_suffix = _idna(host[2:])
        elif "/" in host:
            try:
                self.network = ipaddress.ip_network(host, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid egress CIDR {host!r}: {exc}") from exc
        else:
            # A bare IP is matched as a /32 (or /128) so v4/v6 forms normalize.
            literal = _parse_ip(host)
            self.network = ipaddress.ip_network(literal) if literal is not None else None

        ports = raw.get("ports")
        self.ports: Optional[Set[int]] = (
            {int(p) for p in ports} if isinstance(ports, (list, tuple, set)) and ports else None
        )
        schemes = raw.get("schemes")
        self.schemes: Optional[Set[str]] = (
            {str(s).lower() for s in schemes}
            if isinstance(schemes, (list, tuple, set)) and schemes else None
        )
        agents = raw.get("agents")
        self.agents: Optional[Set[str]] = (
            {str(a) for a in agents} if isinstance(agents, (list, tuple, set)) and agents else None
        )

    def matches(self, dest: Destination, agent_name: str = "",
                resolve: bool = False, timeout: float = 1.0) -> bool:
        if self.agents is not None and agent_name not in self.agents:
            return False
        if self.ports is not None and (dest.port is None or dest.port not in self.ports):
            return False
        if self.schemes is not None and dest.scheme not in self.schemes:
            return False
        return self._host_matches(dest, resolve=resolve, timeout=timeout)

    def _host_matches(self, dest: Destination, resolve: bool = False,
                      timeout: float = 1.0) -> bool:
        if self.any_host:
            return True
        host = dest.host
        if self.wildcard_suffix is not None:
            return host == self.wildcard_suffix or host.endswith("." + self.wildcard_suffix)
        if self.network is not None:
            ips: Sequence[Any]
            literal = dest.ip
            if literal is not None:
                ips = (literal,)
            elif resolve:
                # Only deny entries ask to resolve. A hostname that lands inside
                # a denied CIDR is denied on *any* of its addresses: one route
                # into the blocked range is enough to make the call unsafe.
                ips = dest.resolved_ips(timeout)
            else:
                return False
            for ip in ips:
                try:
                    if ip in self.network:
                        return True
                except TypeError:
                    continue  # v4 address vs v6 network
            return False
        return host == self.host

    def describe(self) -> str:
        bits = [self.host]
        if self.ports:
            bits.append("ports " + ",".join(str(p) for p in sorted(self.ports)))
        if self.schemes:
            bits.append("schemes " + ",".join(sorted(self.schemes)))
        return " ".join(bits)


class EgressPolicy:
    """Compiled ``settings.egress``. Inert unless enabled."""

    __slots__ = ("enabled", "mode", "default", "allow_private", "allow", "deny",
                 "agents", "source", "legacy", "errors", "resolve", "resolve_timeout")

    def __init__(self) -> None:
        self.enabled: bool = False
        self.mode: Optional[str] = None       # None -> inherit engine default_mode
        self.default: str = "allow"
        self.allow_private: bool = True
        self.resolve: bool = True
        self.resolve_timeout: float = 1.0
        self.allow: List[EgressEntry] = []
        self.deny: List[EgressEntry] = []
        self.agents: Dict[str, "EgressPolicy"] = {}
        self.source: str = ""                 # which policy layer set this
        self.legacy: bool = False             # built from settings.egress_allowlist
        self.errors: List[str] = []

    # ── construction ──────────────────────────────────────────────────────

    @classmethod
    def from_settings(
        cls,
        settings: Dict[str, Any],
        *,
        source: str = "",
    ) -> "EgressPolicy":
        """Build from a merged settings dict.

        ``settings.egress`` is authoritative. When it is absent or disabled but
        the legacy ``settings.egress_allowlist`` is populated, we synthesize the
        equivalent policy with the historic warn-only semantics so upgrading
        never turns an existing allowlist into a hard block.
        """
        raw = settings.get("egress")
        if isinstance(raw, dict) and raw.get("enabled"):
            pol = cls._from_dict(raw, source=source)
            pol.source = source
            return pol

        legacy_list = settings.get("egress_allowlist") or []
        if isinstance(legacy_list, (list, tuple)) and legacy_list:
            pol = cls()
            pol.enabled = True
            pol.legacy = True
            pol.mode = "observe"      # historic behavior: warn only, never block
            pol.default = "deny"
            pol.allow_private = True
            pol.source = source
            for item in legacy_list:
                try:
                    pol.allow.append(EgressEntry(item, "allow"))
                except ValueError as exc:
                    pol.errors.append(str(exc))
            return pol

        return cls()

    @classmethod
    def _from_dict(cls, raw: Dict[str, Any], *, source: str = "") -> "EgressPolicy":
        pol = cls()
        pol.enabled = bool(raw.get("enabled", False))
        _mode = str(raw.get("mode") or "").lower()
        pol.mode = _mode if _mode in ("observe", "enforce") else None
        _default = str(raw.get("default") or "allow").lower()
        pol.default = _default if _default in ("allow", "deny") else "allow"
        pol.allow_private = bool(raw.get("allow_private", True))
        pol.resolve = bool(raw.get("resolve", True))
        try:
            pol.resolve_timeout = max(0.05, float(raw.get("resolve_timeout", 1.0)))
        except (TypeError, ValueError):
            pol.resolve_timeout = 1.0
        for key, bucket, act in (("allow", pol.allow, "allow"), ("deny", pol.deny, "deny")):
            for item in raw.get(key) or []:
                try:
                    bucket.append(EgressEntry(item, act))
                except ValueError as exc:
                    pol.errors.append(f"{key}: {exc}")
        agents = raw.get("agents")
        if isinstance(agents, dict):
            for name, sub in agents.items():
                if not isinstance(sub, dict):
                    continue
                # An agent override inherits the parent's posture, then layers
                # its own lists on top — so `agents: {bot: {default: deny}}`
                # tightens one agent without restating the fleet allowlist.
                merged = {
                    "enabled": True,
                    "mode": sub.get("mode", raw.get("mode")),
                    "default": sub.get("default", pol.default),
                    "allow_private": sub.get("allow_private", pol.allow_private),
                    "resolve": sub.get("resolve", pol.resolve),
                    "resolve_timeout": sub.get("resolve_timeout", pol.resolve_timeout),
                    "allow": list(raw.get("allow") or []) + list(sub.get("allow") or []),
                    "deny": list(raw.get("deny") or []) + list(sub.get("deny") or []),
                }
                pol.agents[str(name)] = cls._from_dict(merged, source=source)
        return pol

    def for_agent(self, agent_name: str) -> "EgressPolicy":
        if agent_name and agent_name in self.agents:
            sub = self.agents[agent_name]
            sub.source = self.source
            return sub
        return self

    # ── evaluation ────────────────────────────────────────────────────────

    def verdict(self, dest: Destination, agent_name: str = "") -> Tuple[str, Optional[EgressEntry]]:
        """Return ``(action, matched_entry)`` for one destination.

        Order: explicit deny → private carve-out → allow → default.

        Deny entries and the metadata carve-out see resolved addresses; the
        allow list does not. Resolution only ever tightens — see the module
        docstring for why the reverse would be a hole rather than a feature.
        """
        resolve = self.resolve
        timeout = self.resolve_timeout
        for entry in self.deny:
            if entry.matches(dest, agent_name, resolve=resolve, timeout=timeout):
                return (entry.action if entry.action in ("deny", "warn") else "deny", entry)
        if (
            self.allow_private
            and dest.is_private
            and not dest.is_metadata(resolve=resolve, timeout=timeout)
        ):
            return ("allow", None)
        for entry in self.allow:
            if entry.matches(dest, agent_name):
                return ("allow", entry)
        return ("allow" if self.default == "allow" else "off-allowlist", None)

    def effective_mode(self, action: str, entry: Optional[EgressEntry], *,
                       default_mode: str = "observe", device_mode: Optional[str] = None) -> str:
        """``enforce`` or ``observe`` for a non-allow verdict.

        Shared by the hook (:meth:`evaluate`) and the sandbox's egress proxy,
        so a destination blocks in both places or in neither.
        """
        # Legacy egress_allowlist stays warn-only forever; a real egress
        # block is an explicit opt-in through settings.egress.
        if self.legacy or action == "warn":
            return "observe"
        mode = ((entry.mode if entry is not None and entry.mode else None)
                or self.mode or device_mode or default_mode)
        return "enforce" if str(mode).lower() == "enforce" else "observe"

    def evaluate(
        self,
        event: Dict[str, Any],
        index: int,
        *,
        session_id: str = "",
        agent_name: str = "",
        default_mode: str = "observe",
        device_mode: Optional[str] = None,
        authoritative_sources: Sequence[str] = ("remote",),
        every: bool = False,
    ) -> List[Dict[str, Any]]:
        """Screen an event's destinations. Returns policy findings.

        A shell command gets one finding, the strictest, unless ``every`` is set.
        """
        if not self.enabled:
            return []
        etype = str(event.get("type", ""))
        if etype not in ("network", "shell"):
            return []

        pol = self.for_agent(agent_name)
        try:
            destinations = extract_destinations(event)
        except Exception:
            return []
        if not destinations:
            return []

        findings: List[Dict[str, Any]] = []
        sent: Optional[Set[Tuple[str, Optional[int]]]] = None
        for dest in destinations:
            action, entry = pol.verdict(dest, agent_name)
            if action == "allow":
                continue

            explicit = entry is not None
            if not explicit and (event.get("metadata") or {}).get("model_host") is True:
                continue    # the proxy's check of the agent's own model host
            # A host named only in printed or written text is reported, never
            # blocked. Denied hosts and the org's own egress policy stay strict.
            text_only = False
            if etype == "shell" and not explicit and pol.source not in tuple(authoritative_sources):
                if sent is None:
                    command = str(event.get("command") or "")
                    rest = _without_unsent_text(command)
                    sent = {d.key() for d in (destinations if rest == command else
                                              extract_destinations({**event, "command": rest}))}
                text_only = dest.key() not in sent
            rule_id = RULE_EXPLICIT_DENY if explicit else RULE_OFF_ALLOWLIST
            mode = pol.effective_mode(action, entry, default_mode=default_mode, device_mode=device_mode)

            if explicit:
                title = f"Outbound connection to denied destination: {dest.label()}"
            elif etype == "shell":
                title = f"Shell command contacts destination not on the egress allowlist: {dest.label()}"
            else:
                title = f"Outbound request to destination not on the egress allowlist: {dest.label()}"
            if entry is not None and entry.reason:
                title = f"{title} — {entry.reason}"

            suffix = "" if etype == "network" else f"-{dest.host}"
            finding_id = f"{rule_id}-{index}{suffix}"
            finding: Dict[str, Any] = {
                "id": f"{session_id}:{finding_id}" if session_id else finding_id,
                "severity": "HIGH",
                "category": CATEGORY,
                "title": title,
                "evidence": _truncate(dest.evidence or dest.label()),
                "eventIndex": index,
                "ruleId": rule_id,
                "action": "block" if mode == "enforce" else "warn",
                "mode": mode,
                "remediation": (
                    "The host is built when the command runs, so it cannot be checked "
                    "against the allowlist. Write the host literally."
                    if dest.origin == "dynamic" else
                    f"Add '{dest.host}' to settings.egress.allow if this destination is "
                    "expected, or route the call through an approved endpoint."
                ),
                "egressHost": dest.host,
                # Which layer the verdict came from (remote = the org's signed
                # policy). The unblock help needs it: a local `egress allow`
                # cannot lift a block the org's policy owns.
                "egressSource": pol.source or "default",
            }
            if text_only:
                finding["contextInert"] = True
            if dest.port:
                finding["egressPort"] = dest.port
            # Org-set enforce is authoritative: a local observe downgrade must
            # not let a developer step outside the fleet's egress boundary.
            if mode == "enforce" and pol.source in tuple(authoritative_sources):
                finding["authoritative"] = True
            findings.append(finding)

        # One finding per event is enough for a shell command — a compound
        # command with five off-list hosts is still one decision. It has to be
        # the strictest one: a warned host must not hide a denied one after it.
        if etype == "shell" and findings and not every:
            return [min(findings, key=lambda f: (
                bool(f.get("contextInert")), f["action"] != "block", not f.get("authoritative")))]
        return findings

    # ── introspection (CLI / audit) ───────────────────────────────────────

    def summary(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "legacy": self.legacy,
            "mode": self.mode or "(inherit)",
            "default": self.default,
            "allow_private": self.allow_private,
            "allow": [e.describe() for e in self.allow],
            "deny": [e.describe() for e in self.deny],
            "agents": sorted(self.agents),
            "source": self.source or "default",
            "errors": list(self.errors),
        }


def _truncate(value: str, max_length: int = 220) -> str:
    text = str(value).strip()
    return text if len(text) <= max_length else f"{text[:max_length - 3]}..."
