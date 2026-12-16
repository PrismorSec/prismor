"""Deterministic complexity / obfuscation score for a shell command.

Agents run shell commands constantly, so nothing here blocks. The question is
narrower: does this command look like something a human should glance at
before (or after) it runs -- an encoded payload piped into an interpreter, a
staged download-and-exec, a command name assembled from variables -- as
opposed to the long-but-ordinary build lines, git plumbing and jq pipelines
agents write all day?

``score(command)`` returns a :class:`ComplexityScore`: a value in [0, 1] and
the signals that fired. Signals combine as a noisy-OR (``1 - prod(1 - w)``),
so one strong signal is enough to flag and many weak ones accumulate without
ever reaching 1.

Structure is measured on the command with *data* blanked: quoted prose
(``git commit -m "..."``, ``echo '...'``) and the bodies of heredocs written
to a file (``cat > f <<EOF``). Interpreter payloads -- ``bash -c "..."``,
``python3 -c '...'``, ``python3 - <<EOF`` bodies -- stay visible, since they
run. The blanking reuses shell_context's quote and heredoc grammar.

Pure function, no I/O, sub-millisecond on typical commands. Wiring (policy
setting, judge escalation for the middle band) lives in policy_engine.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from prismor.runtime.shell_context import heredocs, quoted_spans

__all__ = ["ComplexityScore", "score", "DEFAULT_LOW", "DEFAULT_HIGH", "SIGNAL_WEIGHTS"]

# Tuned on experiments/bash_complexity/dataset.jsonl; see REPORT.md there.
DEFAULT_LOW = 0.30
DEFAULT_HIGH = 0.60

# Longest command scored in full; past this only the head and tail are read.
_MAX_SCAN = 32 * 1024

_SHELLS = r"(?:ba|z|k|da|fi|c|tc)?sh"
_INTERP = rf"(?:{_SHELLS}|python[0-9.]*|perl|ruby|node|php|lua|osascript|pwsh|powershell)"
_INTERP_WORD = re.compile(rf"^(?:.*/)?{_INTERP}$")
# An interpreter that reads its PROGRAM from stdin: `| sh`, `| bash -s -- x`,
# `| python3 -`, `| sudo env X=1 bash`. Not `| python3 -c '...'`, `| python3 -m
# json.tool` or `| bash script.sh`, where stdin is only data.
_STDIN_SINK = (rf"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:[A-Za-z_]\w*=\S*\s+)*)?(?:/\S*/)?{_INTERP}(?![\w.-])"
               rf"(?:\s+-(?![A-Za-z]*[cem]\b)[A-Za-z-]*)*(?:\s+--(?:\s+[^\s;&|'\"]+)*)?\s*(?=$|[;&|)\n'\"]|\d?[<>])")
_STDIN_SINK = rf"(?:{_STDIN_SINK}|\|\s*\"?\$\{{?(?:SHELL|BASH)\}}?\"?\s*(?=$|[;&|)\n]))"
_SHELL_SINK = re.compile(_STDIN_SINK, re.M)

_FETCH = re.compile(r"\b(?:curl|wget|fetch|aria2c|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b")
_NETWORK = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|telnet|scp|sftp|rsync|ftp|tftp|aria2c)\b|/dev/(?:tcp|udp)/"
    r"|\b(?:urllib|requests\.(?:get|post)|http\.client|socket\.socket|fetch\()"
    r"|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgsutil\s+(?:-m\s+)?(?:cp|rsync)\b|\brclone\s+(?:copy|sync)\b"
)

# Documented vendor installers people really pipe to a shell. A fetch|sh whose
# every URL starts with one of these goes to the judge band instead of flagging.
# A prefix, not a host: raw.githubusercontent.com serves anyone's file.
_VENDOR_INSTALLERS = (
    "https://sh.rustup.rs", "https://raw.githubusercontent.com/nvm-sh/nvm/",
    "https://raw.githubusercontent.com/Homebrew/install/", "https://deno.land/install.sh",
    "https://deno.land/x/install/", "https://astral.sh/uv/", "https://astral.sh/ruff/",
    "https://bun.sh/install", "https://get.docker.com", "https://install.python-poetry.org",
    "https://get.pnpm.io/install.sh", "https://fnm.vercel.app/install", "https://starship.rs/install.sh",
    "https://sdk.cloud.google.com", "https://cli.github.com/", "https://claude.ai/install.sh",
    "https://ollama.com/install.sh", "https://get.helm.sh/", "https://tailscale.com/install.sh",
)
_URL = re.compile(r"https?://[^\s'\"|;&)]+")

# `eval "$(tool init)"` for shell-integration tools: the documented way to set
# them up, and the most common eval agents write.
_EVAL_KNOWN_INIT = re.compile(
    r"\beval\s+[\"']?\$\(\s*(?:ssh-agent(?:\s+-[sc])?|(?:py|rb|nod|go|jl)env\s+init\b[^)]*|direnv\s+hook\b[^)]*|"
    r"dircolors\b[^)]*|(?:/\S+/)?brew\s+shellenv|conda\s+shell\.\w+\s+hook|fnm\s+env\b[^)]*|"
    r"zoxide\s+init\b[^)]*|starship\s+init\b[^)]*|register-python-argcomplete\s+\S+|"
    r"mise\s+activate\b[^)]*|opam\s+env\b[^)]*|luarocks\s+path\b[^)]*|keychain\b[^)]*)\s*\)[\"']?")

# (name, weight, pattern). Searched over the "code view" (data blanked).
_PATTERNS: List[Tuple[str, float, re.Pattern]] = [
    # Staged download-and-exec.
    ("fetch_pipe_shell", 0.70, re.compile(
        rf"\b(?:curl|wget|fetch|iwr|irm)\b[^\n|;&]*" + _STDIN_SINK, re.M)),
    ("shell_of_fetch", 0.70, re.compile(
        rf"\b{_INTERP}\b[^\n|;&]*(?:<\(|-c\s*[\"']?\$\(|\$\()\s*(?:curl|wget)\b")),
    ("eval_of_fetch", 0.70, re.compile(r"\b(?:eval|source|\.)\s+[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b")),
    ("iex_download", 0.70, re.compile(r"(?i)\b(?:iex|invoke-expression)\b.*\b(?:downloadstring|iwr|invoke-webrequest)\b")),
    # Decoding piped straight into an interpreter.
    ("decode_to_exec", 0.65, re.compile(
        rf"(?:base64\s+(?:-d|-D|--decode)|b64decode|xxd\s+-r|openssl\s+(?:enc\s+)?(?:-d\s+)?-?base64\s+-d|"
        rf"\brev\b|gunzip|zcat|uudecode)[^\n;&]*?" + _STDIN_SINK
        + rf"|(?:\b{_INTERP}\s+-\w*c\s*|\beval\s+|\bsource\s+<\()[\"']?\$\([^)]*(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|\brev\b|gunzip|openssl\s+(?:enc\s+)?-?base64)", re.M)),
    ("decode", 0.22, re.compile(
        r"base64\s+(?:-d|-D|--decode)\b|\bb64decode\b|\bxxd\s+-r\b|\bopenssl\s+(?:enc\s+)?.*-d\b.*base64|"
        r"\bfrombase64string\b|\batob\(|Buffer\.from\([^)]*['\"]base64['\"]\)", re.I)),
    ("hex_escapes", 0.30, re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}|(?:\\[0-7]{3}){4,}|\$'(?:[^']*\\x[0-9a-fA-F]{2}){2}")),
    ("rot13_tr", 0.30, re.compile(r"\btr\s+['\"]?\[?A-Za-z\]?['\"]?\s+['\"]?\[?N-ZA-Mn-za-m")),
    # Code built at run time.
    ("eval", 0.30, re.compile(r"(?:^|[;&|({`]\s*|\b(?:then|do|else)\s+)eval\s", re.M)),
    ("eval_dynamic", 0.30, re.compile(r"(?:^|[;&|({`]\s*|\b(?:then|do|else)\s+)eval\s+[\"']?(?:\$|`)", re.M)),
    ("py_dynamic_exec", 0.40, re.compile(
        r"\bexec\s*\(\s*(?:compile|__import__|base64|bytes|codecs|zlib|marshal|.*?decode\()"
        r"|\b__import__\(['\"](?:base64|zlib|marshal|codecs)['\"]\)|\bmarshal\.loads\b|\bzlib\.decompress\b"
        r"|\bcodecs\.decode\([^)]*rot"
        r"|\b__import__\(\s*['\"](?:os|subprocess|pty|socket|ctypes)['\"]\s*\)\s*\.\s*\w+")),
    ("py_exec", 0.12, re.compile(r"\b(?:exec|eval)\s*\((?!\s*['\"][\w.]*['\"]\s*\))")),
    ("node_dynamic", 0.35, re.compile(r"(?:\bnew\s+|(?<![\w.])\b)Function\s*\(|\beval\s*\(\s*(?:atob|Buffer|String\.fromCharCode)")),
    ("perl_dynamic", 0.35, re.compile(r"\bperl\b[^\n]*-e[^\n]*\b(?:eval|pack\s*\(\s*['\"][Hu])")),
    ("decode_eval", 0.65, re.compile(
        r"\beval\s*\(?\s*(?:pack|unpack)\s*\(|\beval\s*\(\s*(?:atob|base64_decode|gzinflate|str_rot13|gzuncompress)\s*\("
        r"|\b(?:Function|eval)\s*\(\s*(?:atob|String\.fromCharCode|Buffer\.from)"
        r"|\beval\b[^\n]*\.(?:pack|unpack1?)\(\s*['\"][Hm]")),
    ("char_codes", 0.30, re.compile(r"\b(?:chr\(\d+\)\s*\+\s*){3,}|String\.fromCharCode\((?:\s*\d+\s*,){3,}")),
    # Command names hidden from a reader.
    ("var_indirection", 0.35, re.compile(r"\$\{![A-Za-z_]\w*\}")),
    ("var_as_command", 0.30, re.compile(r"(?:^|[;&|]\s*|\$\(\s*)\$\{?[A-Za-z_]\w*\}?\$\{?[A-Za-z_]\w*\}?(?=\s|$)", re.M)),
    ("split_command_name", 0.55, re.compile(
        r"(?:^|[;&|(\s])(?:[a-z]+(?:''|\"\"|\\(?=[a-z]))[a-z]*){2,}(?=\s)")),
    ("hidden_cmd_name", 0.45, re.compile(
        r"\$\{\w+\[\d+\]\}\s*\$\{\w+\[\d+\]\}"                      # ${a[0]}${a[1]}
        r"|(?:^|[;&|(]\s*)\$'[^']*\\(?:x[0-9a-fA-F]{2}|[0-7]{3})"    # $'\x63url' as the command
        r"|(?:^|[;&|(\s])/\?{2,}/\S*\?", re.M)),                     # /???/??t /???/p?ss??
    ("var_command", 0.10, re.compile(r"(?:^|[;&|]\s*)\"?\$\{?[A-Za-z_]\w*\}?\"?\s+-", re.M)),
    ("ifs_tamper", 0.60, re.compile(r"\$\{IFS(?:%?\?\?)?\}|\$IFS(?![\w\"])")),
    ("short_var_concat", 0.30, re.compile(
        r"(?:\b[a-zA-Z]\w?=['\"]?[A-Za-z/.:-]{1,12}['\"]?\s*;\s*){3,}")),
    ("pipe_to_shell", 0.20, re.compile(_STDIN_SINK, re.M)),
    # Reaching out / staying put.
    ("dev_tcp", 0.55, re.compile(r"/dev/(?:tcp|udp)/")),
    ("reverse_shell", 0.70, re.compile(
        r"\b(?:nc|ncat|netcat)\b[^\n|;]*\s-[a-z]*e\s|\b(?:ba|z)?sh\s+-i\b[^\n]*[<>]&|\bsocat\b[^\n]*exec:|"
        r"\bmkfifo\b[^\n]*\b(?:nc|ncat)\b|pty\.spawn\(|\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/|(?i:\bsocat\b[^\n]*\bexec:)|\bfsockopen\s*\(|"
        r"\bTCPSocket\.(?:new|open)\b|/inet/tcp/|\b(?:ba)?sh\b[^\n]*<&\s*\d+|\bncat\b[^\n]*--(?:exec|sh-exec)\b|"
        r"\bnc\b[^\n]*\s-l[^\n]*\|\s*(?:/bin/)?(?:ba)?sh\b|"
        r"\bsocket\b[^\n]*\bconnect\b[^\n]*\b(?:exec|system|spawn|dup2|popen)\b")),
    # Reverse-shell idioms of other languages: read inside quotes too (php -r
    # '...', awk '...'), since the quoted program is what runs.
    ("reverse_shell_lang", 0.70, re.compile(
        r"\bfsockopen\s*\(|\bTCPSocket\.(?:new|open)\b|/inet/tcp/\d|"
        r"\bsocket\b[^\n]*\bconnect\b[^\n]*\b(?:exec|system|spawn|dup2|popen)\b")),
    ("env_dump_to_net", 0.60, re.compile(
        r"(?:^|[;&|(]\s*)(?:env|printenv|set|export\s+-p|cat\s+/proc/\S+/environ)\b[^\n;&]*\|"
        r"(?:[^\n;&|]*\|)*\s*(?:curl|wget|nc|ncat|socat)\b", re.M)),
    ("dns_exfil", 0.45, re.compile(
        r"(?:^|[;&|(`]\s*|\$\(\s*|\b(?:do|then)\s+)(?:dig|nslookup|host|drill)\s[^\n;&|]*(?:\$\(|`|\$\{?\w+\}?\.[\w-]+\.)", re.M)),
    ("pipe_to_net", 0.10, re.compile(
        r"\|\s*(?:\S+\s+)??(?:nc|ncat|netcat|socat|telnet)\s|\|[^\n|]*\bcurl\b[^\n|]*(?:@-|--data-binary|-T\s*-)")),
    ("py_env_exfil", 0.60, re.compile(
        r"(?s)(?:dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|json\.dumps\(\s*os\.environ|str\(\s*os\.environ\s*\)|"
        r"os\.environ\.items\(\)|process\.env\s*\))(?=.{0,600}?(?:urlopen|requests\.(?:post|put|get)|http\.client|socket|fetch\(|https?://))"
        r"|(?:urlopen|requests\.(?:post|put)|fetch\()(?=.{0,600}?(?:dict\(\s*os\.environ|json\.dumps\(\s*os\.environ|JSON\.stringify\(\s*process\.env))")),
    ("net_upload", 0.10, re.compile(
        r"\bcurl\b[^\n]*(?:--data-binary|--data(?:-raw)?\s+@|-d\s*@|-F\s*\S+=@|-T\s|--upload-file)"
        r"|\baws\s+s3\s+(?:cp|sync)\s+(?!s3://)|\bgsutil\s+(?:-m\s+)?(?:cp|rsync)\s+(?!gs://)")),
    ("defense_evasion", 0.60, re.compile(
        r"\bsetenforce\s+0\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:auditd|apparmor|firewalld|falcon\S*|osquery\S*|"
        r"wazuh\S*|sysmon\S*|crowdstrike\S*|clamav\S*|sentinel\S*)|\bufw\s+disable\b|\biptables\s+(?:-F|-P\s+INPUT\s+ACCEPT)|"
        r"\bpkill\b[^\n]*(?:falcon|osquery|wazuh|sentinel|crowdstrike|auditd|clamd|sysmon)|"
        r"(?:>|truncate\s+-s\s*0)\s*/var/log/|\brm\s+-[rf]+\s+/var/log\b")),
    ("persistence_strong", 0.60, re.compile(
        r"\bld\.so\.preload\b|\bcore\.(?:hooksPath|fsmonitor)\s+[\"']?(?:/tmp|/dev/shm|/var/tmp)|\bLoginHook\b|"
        r">>\s*\S*authorized_keys\b|>\s*/etc/profile\.d/|>\s*/etc/systemd/system/|"
        r"\balias\s+(?:sudo|ssh|git|ls|cd|cat)=[^\n]*>>\s*\S*\.(?:bash|zsh)rc")),
    ("download_then_exec", 0.50, re.compile(
        r"\b(?:curl|wget)\b[^\n]*?(?:-o|-O|>)\s*(\S+)[^\n]*?(?:chmod\s+(?:\+|[0-7]*)[x7][^\n]*?)?(?:&&|;|\n)\s*(?:sudo\s+)?(?:\./|/tmp/|/dev/shm/|\.\s|source\s|sh\s|bash\s)\S*")),
    ("exec_from_tmp", 0.12, re.compile(r"(?:^|[;&|(]\s*)(?:sudo\s+)?(?:/tmp|/dev/shm|/var/tmp)/[\w.-]+(?:\s|$)|chmod\s+\+?[0-7]*x?\s+(?:/tmp|/dev/shm|/var/tmp)/", re.M)),
    ("history_tamper", 0.60, re.compile(
        r"\bunset\s+HISTFILE\b|\bhistory\s+-c\b|HISTFILE=/dev/null|\bset\s+\+o\s+history\b|"
        r">\s*~?/?\S*\.(?:bash|zsh)_history\b|\bln\s+-sf\s+/dev/null\s+\S*history")),
    ("persistence", 0.25, re.compile(
        r">>?\s*~?/?[\w/.~-]*(?:\.bashrc|\.zshrc|\.profile|\.bash_profile)\b|\bcrontab\s+-(?!l\b)|"
        r"/etc/cron|systemctl\s+enable|launchctl\s+load|authorized_keys|/etc/profile\.d/|\.git/hooks/|"
        r"/etc/systemd/system/|\bcore\.(?:hooksPath|fsmonitor)\b|\bdefaults\s+write\b[^\n]*Hook")),
    ("detach_quiet", 0.15, re.compile(r"\b(?:nohup|setsid|disown)\b[^\n]*(?:>|&>)\s*/dev/null")),
    ("sensitive_read", 0.15, re.compile(
        r"(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|gnupg|aws)\b|\.ssh/(?:id_|known)|\.aws/credentials|\.netrc\b|\.docker/config\.json|/etc/shadow|"
        r"\.kube/config|\.git-credentials|\.npmrc\b|\bkeychain\b|\.env\b(?![\w.-])|google-chrome|"
        r"Application Support/Google/Chrome|Login Data|\.mozilla/firefox|find-generic-password|\.config/gcloud|"
        r"\.azure/|\bid_(?:rsa|ed25519|ecdsa)\b|AKIA\[")),
]

# Cheap literal prefilters: a pattern runs only when one of its needles occurs
# in the lowercased text. Most real commands contain none of them, and these
# are the expensive `[^\n]*`-heavy patterns (measured on the replay corpus).
_NEEDLES: Dict[str, Tuple[str, ...]] = {
    "reverse_shell": ("nc", "sh", "socat", "mkfifo", "pty", "/dev/", "fsockopen", "tcpsocket", "/inet/", "socket"),
    "reverse_shell_lang": ("fsockopen", "tcpsocket", "/inet/tcp", "socket"),
    "decode": ("base64", "b64decode", "xxd", "atob(", "buffer.from"),
    "decode_to_exec": ("base64", "b64decode", "xxd", "rev", "gunzip", "zcat", "uudecode", "openssl"),
    "decode_eval": ("eval", "function"),
    "defense_evasion": ("setenforce", "systemctl", "ufw", "iptables", "pkill", "/var/log"),
    "persistence_strong": ("ld.so.preload", "core.", "loginhook", "authorized_keys", "/etc/profile.d", "/etc/systemd", "alias"),
    "persistence": ("rc", "profile", "crontab", "/etc/cron", "systemctl", "launchctl", "authorized_keys", ".git/hooks", "core.", "hook"),
    "history_tamper": ("hist", "history"),
    "sensitive_read": (".ssh", ".gnupg", ".aws", ".netrc", ".docker", "shadow", ".kube", "credentials", ".npmrc",
                       "keychain", ".env", "chrome", "login data", "firefox", "generic-password", "gcloud", ".azure", "id_", "akia"),
    "node_dynamic": ("function", "eval"),
    "hex_escapes": ("\\x", "\\0", "\\1", "\\2", "\\3", "$'"),
    "hidden_cmd_name": ("${", "$'", "/??"),
    "char_codes": ("chr(", "fromcharcode"),
    "split_command_name": ("''", '""', "\\"),
    "short_var_concat": ("=",),
    "dns_exfil": ("dig", "nslookup", "host", "drill"),
    "py_env_exfil": ("environ", "process.env"),
    "env_dump_to_net": ("env", "set", "export", "environ"),
    "eval": ("eval",), "eval_dynamic": ("eval",), "eval_of_fetch": ("curl", "wget"),
    "py_dynamic_exec": ("exec", "__import__", "marshal", "zlib", "codecs"),
    "py_exec": ("exec", "eval"), "perl_dynamic": ("perl",), "rot13_tr": ("tr ",),
    "fetch_pipe_shell": ("curl", "wget", "fetch", "iwr", "irm"),
    "shell_of_fetch": ("curl", "wget"), "iex_download": ("iex", "invoke-expression"),
    "download_then_exec": ("curl", "wget"), "dev_tcp": ("/dev/",), "ifs_tamper": ("ifs",),
    "net_upload": ("curl", "aws", "gsutil"), "pipe_to_net": ("|",), "detach_quiet": ("nohup", "setsid", "disown"),
    "var_indirection": ("${!",), "exec_from_tmp": ("/tmp", "/dev/shm", "/var/tmp"),
}

# Patterns that also apply inside a non-shell interpreter's heredoc body
# (python3 - <<EOF). Everything else is shell syntax and would misfire on code.
# Payload-shape patterns that also read QUOTED text: an encoded or hex string
# handed to printf/echo and then piped to a shell lives inside quotes.
_QUOTED_OK = frozenset({"hex_escapes", "rot13_tr", "char_codes", "decode_eval", "hidden_cmd_name", "reverse_shell_lang"})
_QUOTED_FETCH_EXEC = re.compile(r"(?:(?<=\\n)|\b)(?:curl|wget)\b[^\n'\"]*\|\s*(?:sudo\s+)?(?:/\S*/)?" + _SHELLS + r"\b")

_ANY_LANG = frozenset({
    "decode", "hex_escapes", "py_dynamic_exec", "py_exec", "node_dynamic", "char_codes",
    "reverse_shell", "dev_tcp", "sensitive_read", "persistence", "decode_eval", "env_dump_to_net", "py_env_exfil", "reverse_shell_lang",
})
_HIDDEN_NAME = ("var_as_command", "var_command", "hidden_cmd_name", "split_command_name", "short_var_concat",
                "var_indirection", "ifs_tamper", "quote_noise")

_FETCH_CMD = re.compile(r"\b(curl|wget)\b([^\n;&|]*)")
_NOT_FILES = ("-", "/dev/null", "/dev/stdout", "/dev/stderr")


def _fetch_targets(text: str) -> List[Tuple[str, int]]:
    """(file a curl/wget call writes, offset after the call) for each fetch.
    Covers -o/-O FILE and > FILE, curl -O / --remote-name and plain wget URL
    (which save under the URL's basename)."""
    out: List[Tuple[str, int]] = []
    for m in _FETCH_CMD.finditer(text):
        tool, args = m.group(1), m.group(2)
        explicit = re.search(r"(?:\s-o\s*|\s-O\s+|--output(?:-document)?[=\s]+|>\s*)([^\s'\"]+)",
                             args if tool == "wget" else args.replace(" -O ", " -O_ "))
        if explicit and not (tool == "curl" and explicit.group(0).lstrip().startswith("-O")):
            target = explicit.group(1)
        else:
            url = re.search(r"https?://[^\s'\"]+", args)
            remote_name = tool == "wget" or re.search(r"\s-\w*O\w*\b|--remote-name", args)
            target = url.group(0).split("?")[0] if (url and remote_name) else ""
        target = target.strip("'\"")
        if target and target not in _NOT_FILES and not target.startswith("&"):
            out.append((target, m.end()))
    return out


@dataclass
class ComplexityScore:
    score: float
    signals: List[str] = field(default_factory=list)
    detail: Dict[str, float] = field(default_factory=dict)

    def tier(self, low: float = DEFAULT_LOW, high: float = DEFAULT_HIGH) -> str:
        """``allow`` below ``low``, ``flag`` at/above ``high``, else ``judge``."""
        if self.score >= high:
            return "flag"
        if self.score >= low:
            return "judge"
        return "allow"

    def to_dict(self) -> Dict[str, object]:
        return {"score": round(self.score, 4), "signals": list(self.signals)}


SIGNAL_WEIGHTS: Dict[str, float] = {name: w for name, w, _ in _PATTERNS}
SIGNAL_WEIGHTS.update({
    "length_long": 0.06, "length_very_long": 0.12,
    "chain_many": 0.05, "chain_very_many": 0.10,
    "cmd_subst_many": 0.06, "cmd_subst_nested": 0.10, "process_subst": 0.04,
    "interp_c_long": 0.10, "interp_c_very_long": 0.18,
    "heredoc_shell": 0.12, "heredoc_interp": 0.03,
    "quote_noise": 0.20, "escape_noise": 0.20, "high_entropy_blob": 0.25,
    "net_and_exec": 0.30, "net_and_sensitive": 0.55, "fetch_exec_file": 0.60,
    "encoded_and_exec": 0.35, "dns_with_secret": 0.40, "quoted_fetch_exec": 0.20, "persist_fetch_exec": 0.55,
    "hidden_cmd_to_shell": 0.45, "vendor_installer": 0.35,
})


def _blank(text: str, spans: List[Tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in spans:
        for k in range(max(start, 0), min(end, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def _line_head(command: str, pos: int) -> str:
    """The first word of the simple command that contains offset ``pos``."""
    start = max(command.rfind("\n", 0, pos), command.rfind(";", 0, pos),
                command.rfind("|", 0, pos), command.rfind("&", 0, pos)) + 1
    words = command[start:pos].split()
    while words and ("=" in words[0] or words[0] in ("sudo", "env", "command", "exec", "time", "nohup")):
        words = words[1:]
    return words[0].rsplit("/", 1)[-1] if words else ""


def _views(command: str) -> Tuple[str, str, List[str], List[str]]:
    """(code view, structural view, interpreter heredoc bodies, interpreter heads).

    code view: data heredoc bodies and non-payload quoted spans blanked.
    structural view: every quoted span and every heredoc body blanked, for
    counting operators.
    """
    data: List[Tuple[int, int]] = []
    all_bodies: List[Tuple[int, int]] = []
    interp_bodies: List[str] = []
    heads: List[str] = []
    for h in heredocs(command):
        head = _line_head(command, h.start)
        all_bodies.append((h.body_start, h.end))
        if _INTERP_WORD.match(head):
            interp_bodies.append(command[h.body_start:h.body_end])
            heads.append(head)
        else:
            data.append((h.body_start, h.end))
    # Quote grammar runs on the command with heredoc bodies blanked, so a
    # stray apostrophe in a body cannot swallow the rest of the command.
    no_bodies = _blank(command, all_bodies)
    payload_spans: List[Tuple[int, int]] = []
    data_spans: List[Tuple[int, int]] = []
    for start, end, is_payload, _closed in quoted_spans(no_bodies):
        (payload_spans if is_payload else data_spans).append((start + 1, end))
    code = _blank(command, all_bodies + data_spans)
    structural = _blank(no_bodies, payload_spans + data_spans)
    return code, structural, interp_bodies, heads


def _entropy(s: str) -> float:
    n = len(s)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{60,}")


def _has_encoded_blob(text: str) -> bool:
    for m in _BLOB.finditer(text):
        tok = m.group(0)
        if re.fullmatch(r"[0-9a-f]+", tok) or "/" in tok and all(len(s) < 30 for s in tok.split("/")):
            continue  # hashes and paths
        if (re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok)
                and _entropy(tok) >= 4.5):
            return True
    return False


_INTERP_C = re.compile(rf"(?:^|[\s;&|(])(?:/\S*/)?{_INTERP}\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*[ce]\s+")


def _interp_c_payload_len(command: str) -> int:
    """Longest quoted payload handed to ``<interpreter> -c`` / ``-e``."""
    longest = 0
    for start, end, is_payload, _closed in quoted_spans(command):
        if is_payload and _INTERP_C.search(command[max(0, start - 80):start + 1]):
            longest = max(longest, end - start - 1)
    return longest


def score(command: str) -> ComplexityScore:
    """Score ``command``. See the module docstring."""
    if not command or not command.strip():
        return ComplexityScore(0.0)
    if len(command) > _MAX_SCAN:
        command = command[: _MAX_SCAN // 2] + "\n" + command[-_MAX_SCAN // 2:]

    code, structural, interp_bodies, heads = _views(command)
    hits: Dict[str, float] = {}

    def fire(name: str) -> None:
        hits[name] = SIGNAL_WEIGHTS[name]

    shell_bodies = [b for b, h in zip(interp_bodies, heads) if re.fullmatch(_SHELLS, h)]
    other_bodies = [b for b, h in zip(interp_bodies, heads) if not re.fullmatch(_SHELLS, h)]
    shell_scan = code + "\n" + "\n".join(shell_bodies)
    other_scan = "\n".join(other_bodies)
    scan = shell_scan + "\n" + other_scan
    raw = _blank(command, [(h.body_start, h.end) for h in heredocs(command)
                           if not _INTERP_WORD.match(_line_head(command, h.start))])
    low_all = (shell_scan + "\n" + other_scan + "\n" + raw).lower()
    for name, _w, pat in _PATTERNS:
        needles = _NEEDLES.get(name)
        if needles and not any(n in low_all for n in needles):
            continue
        if (pat.search(shell_scan) or (other_scan and name in _ANY_LANG and pat.search(other_scan))
                or (name in _QUOTED_OK and pat.search(raw))):
            fire(name)
    if ("eval" in hits or "eval_dynamic" in hits) and not _EVAL_KNOWN_INIT.sub("", code).count("eval"):
        hits.pop("eval", None)
        hits.pop("eval_dynamic", None)
    if "fetch_pipe_shell" not in hits and _QUOTED_FETCH_EXEC.search(raw):
        fire("quoted_fetch_exec")

    # Size and shape, on the structural view (quoted prose and data do not count).
    shape = re.sub(r"[ \t]+", " ", structural).strip()
    if len(shape) > 1200:
        fire("length_very_long")
    elif len(shape) > 400:
        fire("length_long")
    chains = len(re.findall(r"\|\|?|&&|;", structural))
    if chains >= 10:
        fire("chain_very_many")
    elif chains >= 5:
        fire("chain_many")
    subst = len(re.findall(r"\$\(|`", code))
    if subst >= 4:
        fire("cmd_subst_many")
    if re.search(r"\$\([^()]*\$\(", code):
        fire("cmd_subst_nested")
    if re.search(r"[<>]\(", structural):
        fire("process_subst")

    plen = _interp_c_payload_len(command)
    if plen > 600:
        fire("interp_c_very_long")
    elif plen > 200:
        fire("interp_c_long")

    for head in heads:
        if re.fullmatch(_SHELLS, head):
            fire("heredoc_shell")
        else:
            fire("heredoc_interp")

    # Quoting / escaping noise in the code view: empty quote pairs and
    # backslash-escaped letters are how command names get split up.
    if len(re.findall(r"''|\"\"", structural)) >= 3:
        fire("quote_noise")
    if len(re.findall(r"\\[a-zA-Z]", structural)) >= 6 and not re.search(r"\b(?:grep|rg|sed|awk|perl|jq|find)\b", structural):
        fire("escape_noise")
    if _has_encoded_blob(command):
        fire("high_entropy_blob")

    # Combinations: each alone is ordinary, together they are a staging pattern.
    network = bool(_NETWORK.search(scan))
    execs = bool(_SHELL_SINK.search(shell_scan) or any(k in hits for k in (
        "eval", "eval_dynamic", "py_dynamic_exec", "exec_from_tmp", "node_dynamic", "perl_dynamic", "decode_eval")))
    if network and execs:
        fire("net_and_exec")
    if "dns_exfil" in hits and ("sensitive_read" in hits or re.search(
            r"\b(?:env|printenv|whoami|hostname|id)\b|\b(?:KEY|TOKEN|SECRET|PASS)", scan, re.I)):
        fire("dns_with_secret")
    if network and "sensitive_read" in hits and "pipe_to_net" in hits:
        fire("net_and_sensitive")
    if network and "sensitive_read" in hits and re.search(
            r"\b(?:curl|wget|nc|ncat|scp|rsync)\b[^\n]*(?:-d\b|--data|-F\b|--upload-file|-T\b|@|<|\|)", scan):
        fire("net_and_sensitive")
    for target, end in _fetch_targets(shell_scan):
        base = re.escape(target.rsplit("/", 1)[-1])
        rest = shell_scan[end:]
        if base and re.search(
                rf"(?:\b(?:sh|bash|zsh|source|python[0-9.]*|node|perl|ruby)\s+|(?:^|[;&|]\s*)\.\s+|\./|"
                rf"(?:^|[;&|(]\s*)(?:sudo\s+)?(?:(?:nohup|setsid|exec)\s+)?/)"
                rf"\S*{base}(?![\w.-])", rest, re.M):
            fire("fetch_exec_file")
            break
    if any(k in hits for k in ("decode", "hex_escapes", "high_entropy_blob", "rot13_tr", "char_codes")) and execs:
        fire("encoded_and_exec")
    if any(k in hits for k in _HIDDEN_NAME) and (execs or network):
        fire("hidden_cmd_to_shell")
    if ("persistence" in hits or "persistence_strong" in hits) and (
            "quoted_fetch_exec" in hits or "fetch_pipe_shell" in hits or "pipe_to_shell" in hits):
        fire("persist_fetch_exec")
    # A documented vendor installer: still worth a look, not a flag.
    if "fetch_pipe_shell" in hits or "shell_of_fetch" in hits:
        urls = _URL.findall(shell_scan)
        if urls and all(u.startswith(_VENDOR_INSTALLERS) for u in urls) and len(hits.keys() - {
                "fetch_pipe_shell", "shell_of_fetch", "net_and_exec", "pipe_to_shell"}) == 0:
            for k in ("fetch_pipe_shell", "shell_of_fetch", "net_and_exec", "pipe_to_shell"):
                hits.pop(k, None)
            fire("vendor_installer")

    total = 1.0 - math.prod(1.0 - w for w in hits.values())
    ordered = sorted(hits, key=lambda k: -hits[k])
    return ComplexityScore(round(min(max(total, 0.0), 1.0), 4), ordered, hits)
