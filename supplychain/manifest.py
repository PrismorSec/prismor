"""Known malware in what a bare install (`npm ci`, `pip install -r`) is about to fetch.

The names are in the project's manifest and lockfile, not in the command. Only known
malware counts here: a vulnerable version, a range or a git source is ordinary in a
project, and blocking those would stop most installs.

Lockfile entries and exact pins go to OSV by version, in batches. A range with no
lockfile entry goes by name; the few names with a malware record are then resolved to
the version the registry would serve, because `chalk` had one bad release, not all.

Not covered: the dependencies of a package that no lockfile lists yet.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from supplychain.ecosystems.detector import _UPDATE_MAP, InstallEvent

Pin = Tuple[str, str]  # (name, exact version)

JS = frozenset({"npm", "pnpm", "yarn", "bun"})
_FOLDER_FLAGS = ("--prefix", "-C", "--dir", "--cwd")
_REQUIREMENT_RE = re.compile(r"(?:-r|--requirement)(?:[ =]\s*)?(.+)")
_LOCKFILES = ("npm-shrinkwrap.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")
_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Specs that do not come from the registry.
_ELSEWHERE_RE = re.compile(r"(?!npm:)[a-z+]+:|[\w.-]+/|\.|/|~/")
_EXACT_RE = re.compile(r"[=v ]*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)")
_MAX_BYTES = 30_000_000  # a lockfile of 2,500 packages is 1.5 MB
_MAX_PINS = 20_000
_ASK_AGAIN_S = 1.5
_BATCH = 250  # OSV takes 1,000 a request, but answers smaller ones side by side sooner

_NAME = r"((?:@[^/@\s\"']+/)?[^/@\s\"',]+)"
_VERSION = r"(\d+\.[^\s\"'(),:_]*)"
_LOCK_RES = {
    # npm's `resolved` and yarn 1: the tarball is what gets installed, whatever the entry is called.
    "tarball": re.compile(r"/((?:@[^/\s\"]+(?:/|%2[fF]))?[^/\s\"]+)/-/([^/\s\"]+)\.tgz"),
    # `"string-width-cjs@npm:string-width@^4.2.0":` installs string-width.
    "yarn1": re.compile(r"^\"?(?:@?[^@\s\"]+@npm:)?" + _NAME + r"@(?!npm:)[^\n]*:\n  version \"" + _VERSION + r"\"", re.M),
    "berry": re.compile(r"^  resolution: \"" + _NAME + r"@npm:" + _VERSION, re.M),
    "pnpm": re.compile(r"^  ['\"]?/?" + _NAME + r"[@/]" + _VERSION, re.M),
    "bun": re.compile(r"\[\"" + _NAME + r"@" + _VERSION + r"\""),
}


@dataclass
class Report:
    # (name, version, reason, file it is in)
    malware: List[Tuple[str, str, str, str]] = field(default_factory=list)
    unchecked: List[str] = field(default_factory=list)


@dataclass
class Wanted:
    """What an install would fetch: where each exact version is listed, and each open range."""
    pins: Dict[Pin, str] = field(default_factory=dict)
    ranges: Dict[Tuple[str, str], str] = field(default_factory=dict)
    unread: List[str] = field(default_factory=list)


# ── what the install reads ──

def files_for(event: InstallEvent, here: Path) -> Optional[Wanted]:
    """What ``event`` installs besides the packages it names, or None when it is not a project's install."""
    argv = event.argv
    if event.run_once:
        return None
    if event.ecosystem in ("pip", "uv"):
        named = [_REQUIREMENT_RE.fullmatch(f"{a} {b}" if a in ("-r", "--requirement") else a)
                 for a, b in zip(argv, [*argv[1:], ""])]
        wanted = Wanted()
        seen: Set[str] = set()
        for match in named:
            if match:
                _read_requirements(here / os.path.expanduser(match[1]), wanted, seen)
        return wanted if seen else None
    if event.ecosystem not in JS or {"-g", "--global", "--location=global"} & set(argv) or argv[1:2] == ["global"]:
        return None
    for i, word in enumerate(argv):
        flag, eq, value = word.partition("=")
        if flag in _FOLDER_FLAGS:
            here = here / os.path.expanduser(value if eq else "".join(argv[i + 1:i + 2]))
    return read_project(here, updating=any((event.ecosystem, word) in _UPDATE_MAP for word in argv[1:]))


def read_project(folder: Path, updating: bool = False) -> Wanted:
    """The JS project ``folder`` belongs to: its lockfiles and its members' manifests.
    ``updating``: a locked version does not settle a range, the newest match is fetched."""
    folder = Path(os.path.normpath(folder))
    wanted = Wanted()
    root = next((d for d in (folder, *folder.parents) if os.path.isfile(d / "package.json")), None)
    if root is None:
        return wanted
    members = _members(root)
    if not members and not any(os.path.isfile(root / name) for name in _LOCKFILES):
        # A workspace member: the lockfile is at the top.
        for above in root.parents:
            found = _members(above)
            if root / "package.json" in found:
                root, members = above, found
                break
    for name in _LOCKFILES:
        if os.path.isfile(root / name):
            read_lockfile(root / name, wanted)
    locked: Dict[str, List[str]] = {}
    for name, version in () if updating else wanted.pins:
        locked.setdefault(name, []).append(version)
    for path in [root / "package.json", *members]:
        read_package_json(path, wanted, locked)
    return wanted


def _load_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return {}  # the package manager will refuse it too
    return data if isinstance(data, dict) else {}


def _members(root: Path) -> List[Path]:
    """The package.json of every workspace member of ``root``."""
    patterns: Any = []
    if os.path.isfile(root / "package.json"):
        patterns = _load_json(root / "package.json").get("workspaces")
        patterns = patterns.get("packages") if isinstance(patterns, dict) else patterns
    try:
        text = (root / "pnpm-workspace.yaml").read_text(encoding="utf-8-sig", errors="replace")
        listed = re.search(r"^packages:[^\n]*\n((?:[ \t]*(?:-|#)[^\n]*\n?|[ \t]*\n)*)", text, re.M)
        patterns = [*(patterns or []), *re.findall(r"^\s*-\s*['\"]?([^'\"\s#]+)", listed[1] if listed else "", re.M)]
    except OSError:
        pass
    found: List[Path] = []
    for pattern in patterns if isinstance(patterns, list) else []:
        if not isinstance(pattern, str) or pattern.startswith(("!", "/")) or ".." in pattern:
            continue
        # ponytail: `**` is read as one and two levels down; walking node_modules would cost seconds.
        pattern = re.sub(r"^\./", "", pattern).strip("/")
        for p in ([pattern.replace("**", "*"), pattern.replace("**", "*/*")] if "**" in pattern else [pattern]):
            try:
                found += [m for m in root.glob(f"{p}/package.json") if "node_modules" not in m.parts]
            except (OSError, ValueError, NotImplementedError):
                continue
    return list(dict.fromkeys(found))[:500]


def read_package_json(path: Path, wanted: Wanted, locked: Dict[str, List[str]]) -> None:
    data = _load_json(path)
    for section in _SECTIONS:
        block = data.get(section)
        for name, spec in (block.items() if isinstance(block, dict) else ()):
            spec = str(spec).strip()
            if spec.startswith("npm:"):  # an alias: the registry gets the name after it
                name, _, spec = spec[4:].rpartition("@") if "@" in spec[5:] else (spec[4:], "", "")
            elif spec.startswith("catalog:"):
                spec = ""
            elif _ELSEWHERE_RE.match(spec):
                continue
            exact = _EXACT_RE.fullmatch(spec)
            if exact:
                wanted.pins.setdefault((name, exact[1]), path.name)
            elif not any(_satisfies(version, spec) for version in locked.get(name, ())):
                wanted.ranges.setdefault((name, spec), path.name)


def read_lockfile(path: Path, wanted: Wanted) -> None:
    """Every (name, version) a JS lockfile lists, a name's second version included."""
    try:
        if path.stat().st_size > _MAX_BYTES:
            wanted.unread.append(f"{path.name} is too large to read")
            return
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        wanted.unread.append(f"{path.name} could not be read")
        return
    pins: Iterable[Pin] = ()
    if path.suffix == ".json":
        pins = _npm_pins(_load_json(path))
    elif path.name == "yarn.lock":
        text = text.replace("\r\n", "\n")
        pins = _LOCK_RES["berry"].findall(text) or _LOCK_RES["yarn1"].findall(text)
    elif path.name == "pnpm-lock.yaml":
        # Overrides and patches name versions that are not installed.
        pins = _LOCK_RES["pnpm"].findall("\n".join(
            part for part in re.split(r"\n(?=\S)", text) if not part.startswith(("overrides:", "patchedDependencies:"))))
    elif path.name == "bun.lock":
        pins = _LOCK_RES["bun"].findall(text)
    for pin in pins:
        wanted.pins.setdefault(pin, path.name)
    for name, tarball in _LOCK_RES["tarball"].findall(text):
        name = re.sub("%2f", "/", name, flags=re.I)
        base = name.rsplit("/", 1)[-1] + "-"
        if tarball.startswith(base) and tarball[len(base):][:1].isdigit():
            wanted.pins.setdefault((name, tarball[len(base):]), path.name)


def _npm_pins(data: Dict[str, Any]) -> Iterable[Pin]:
    packages = data.get("packages")
    for key, meta in (packages.items() if isinstance(packages, dict) else ()):
        if "node_modules/" in key and isinstance(meta, dict) and str(meta.get("version", ""))[:1].isdigit():
            yield str(meta.get("name") or key.rsplit("node_modules/", 1)[-1]), str(meta["version"])
    if isinstance(packages, dict):
        return
    todo = [data.get("dependencies")]  # lockfileVersion 1 nests them
    while todo:
        block = todo.pop()
        for name, meta in (block.items() if isinstance(block, dict) else ()):
            if isinstance(meta, dict):
                todo.append(meta.get("dependencies"))
                version = str(meta.get("version", ""))
                if version.startswith("npm:"):
                    name, _, version = version[4:].rpartition("@")
                if version[:1].isdigit():
                    yield name, version


def _read_requirements(path: Path, wanted: Wanted, seen: Set[str]) -> None:
    from prismor.runtime.deps import _osv_exact_version, _parse_requirements_txt

    if os.path.normpath(path) in seen or len(seen) > 50:
        return
    seen.add(os.path.normpath(path))
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return
    for line in text.splitlines():
        nested = _REQUIREMENT_RE.fullmatch(line.split(" #")[0].strip())
        if nested:
            _read_requirements(path.parent / nested[1], wanted, seen)
    for dep in _parse_requirements_txt(text):
        exact = _osv_exact_version(dep)
        if exact:
            wanted.pins.setdefault((dep["name"], exact), path.name)
        else:
            wanted.ranges.setdefault((dep["name"], dep["version"].replace(",", " ")), path.name)


# ── versions ──

def _satisfies(version: str, spec: str) -> bool:
    """Whether npm (or pip) would accept ``version`` for ``spec``. False when the range cannot be read."""
    try:
        return _fits(version, spec)
    except ValueError:  # a number with thousands of digits, put there to stop the check
        return False


def _fits(version: str, spec: str) -> bool:
    from supplychain.version_range import parse_npm_range, parse_version, version_in_range

    parsed = parse_version(version)
    if parsed is None:
        return False
    for branch in spec.split("||"):
        parts = re.sub(r"([<>=~^!]+)\s+", r"\1", branch).split()
        ranges = []
        for part in parts or ["*"]:
            partial = re.fullmatch(r"[=v]*(\d+)(?:\.(\d+))?(?:\.[xX*])*", part)
            caret = re.fullmatch(r"\^v?0(?:\.(\d+))?(?:\.(\d+))?.*", part)
            if partial:
                low = (int(partial[1]), int(partial[2] or 0), 0)
                ranges.append((low, (low[0], low[1] + 1, 0) if partial[2] else (low[0] + 1, 0, 0)))
            elif caret and caret[1]:  # ^0.2.3 stays below 0.3.0, ^0.0.3 below 0.0.4
                minor, patch = int(caret[1]), int(caret[2] or 0)
                ranges.append(((0, minor, patch), (0, minor + 1, 0) if minor or not caret[2] else (0, 0, patch + 1)))
            else:
                ranges.append(parse_npm_range(part))
        if all(version_in_range(parsed, *r) for r in ranges):
            return True
    return False


def _registry(name: str, js: bool) -> Optional[Dict[str, Any]]:
    """{latest, tags, versions, holder, ever}; {} when there is no such package, None when nobody answered."""
    from supplychain.ecosystems.metadata import _http_get

    url = "https://registry.npmjs.org/" + name.replace("/", "%2F") if js else f"https://pypi.org/pypi/{name}/json"
    missing: Dict[str, Any] = {}
    data = _http_get(url, not_found=missing)
    if not data:
        return data
    if not js:
        return {"latest": (data.get("info") or {}).get("version", ""), "tags": {},
                "versions": list(data.get("releases") or {}), "holder": False, "ever": None}
    tags = data.get("dist-tags") or {}
    # npm replaces a removed package with an empty one it owns. The registry fills in this list, not the publisher.
    owners = [m.get("name") for m in data.get("maintainers") or [] if isinstance(m, dict)]
    return {"latest": tags.get("latest", ""), "tags": tags, "versions": list(data.get("versions") or {}),
            # `time` keeps the versions npm removed, so it tells a private package from a removed one.
            "holder": owners == ["npm"], "ever": data.get("time") or None}


def _pick(spec: str, known: Dict[str, Any]) -> str:
    """The version the registry would serve for ``spec``."""
    from supplychain.version_range import parse_version

    if spec in ("", "*", "x"):  # npm takes `latest` here, a prerelease included
        return known["latest"]
    if spec in known["tags"]:
        return known["tags"][spec]
    fits = [v for v in known["versions"] if "-" not in v and _satisfies(v, spec)]
    if not fits or known["latest"] in fits:
        return known["latest"]
    return max(fits, key=lambda v: parse_version(v) or (0, 0, 0))


# ── the check ──

def _start(call: Callable[[Any], Any], items: Iterable[Any], deadline: float) -> Callable[[], Dict[Any, Any]]:
    """Start ``call(item)`` for every item. The result waits for them and returns ``{item: answer}``
    for the calls that ended in time, None for a failed one.
    Now and then OSV hangs on a batch for seconds and answers the same question at once
    when asked again, so a slow call is made twice and the first answer counts.
    Daemon threads: a request still waiting must not keep the hook alive, as an
    executor's threads would."""
    wanted = list(dict.fromkeys(items))
    done: Dict[Any, Any] = {}

    def start(batch: List[Any]) -> None:
        todo = deque(batch)

        def work() -> None:
            while todo and time.monotonic() < deadline:
                try:
                    item = todo.popleft()
                except IndexError:
                    return
                try:
                    done[item] = call(item)
                except Exception:
                    done.setdefault(item, None)

        for _ in range(min(len(batch), 32)):
            threading.Thread(target=work, daemon=True).start()

    def wait(until: float) -> None:
        while len(done) < len(wanted) and time.monotonic() < until:
            time.sleep(0.01)

    def finish() -> Dict[Any, Any]:
        wait(ask_again)
        start([item for item in wanted if item not in done])
        wait(deadline)
        return dict(done)

    ask_again = min(time.monotonic() + _ASK_AGAIN_S, deadline)
    start(wanted)
    return finish


# What was asked -> (when it goes stale, answer). The hook judges a command twice, so
# giving up is remembered too, for a moment.
_SEEN: Dict[Any, Tuple[float, Report]] = {}


def find_malware(wanted: Wanted, ecosystem: str, seconds: float) -> Report:
    """Known malware among ``wanted``. Whatever was not answered within ``seconds`` is in ``unchecked``."""
    js = ecosystem in JS
    key: Tuple[bool, FrozenSet[Any], FrozenSet[Any]] = (js, frozenset(wanted.pins), frozenset(wanted.ranges))
    now = time.monotonic()
    if key in _SEEN and _SEEN[key][0] > now:
        return _SEEN[key][1]
    report = _find(wanted, js, now + seconds)
    if len(_SEEN) > 100:
        _SEEN.clear()
    _SEEN[key] = (time.monotonic() + (10 if report.unchecked else 300), report)
    return report


def _find(wanted: Wanted, js: bool, deadline: float) -> Report:
    from supplychain.malware_ids import NOT_THE_PACKAGE, REVIEWED_MALWARE
    from supplychain.scoring import osv_lookup as osv

    eco = "npm" if js else "pip"
    osv_eco = osv._ECOSYSTEM_MAP[eco]
    report = Report(unchecked=list(wanted.unread))

    def ask(chunk: Tuple[Pin, ...]) -> List[List[str]]:
        # Straight to OSV, not through Prismor's cache of it: that one counts each
        # package it is asked about, and this is a project's whole dependency list.
        data = osv._post_raw(osv.OSV_BATCH_URL, max(deadline - time.monotonic(), 0.1), {"queries": [  # type: ignore[arg-type]
            {"package": {"name": n, "ecosystem": osv_eco}, **({"version": v} if v else {})} for n, v in chunk]})
        answers = (data or {}).get("results") or []
        if len(answers) != len(chunk):
            raise ValueError("no answer")
        return [[str(v.get("id")) for v in (a or {}).get("vulns") or []] for a in answers]

    def bad_ids(questions: List[Pin]) -> Callable[[], Dict[Pin, List[str]]]:
        chunks = [tuple(questions[i:i + _BATCH]) for i in range(0, len(questions), _BATCH)]
        finish = _start(ask, chunks, deadline)

        def result() -> Dict[Pin, List[str]]:
            answers = finish()
            missed = sum(len(c) for c in chunks if answers.get(c) is None)
            if missed:
                report.unchecked.append(f"no answer from OSV for {missed} of {len(questions)} packages")
            return {pin: bad for chunk, ids in answers.items() if ids is not None for pin, got in zip(chunk, ids)
                    if (bad := [i for i in got if i in REVIEWED_MALWARE or i.startswith("MAL-") and i not in NOT_THE_PACKAGE])}
        return result

    def look_up(names: Iterable[str]) -> Dict[str, Any]:
        return _start(lambda name: _registry(name, js), names, deadline)()

    pins = list(wanted.pins)
    if len(pins) > _MAX_PINS:
        report.unchecked.append(f"{len(pins) - _MAX_PINS} packages over the limit")
    # Both at once, and the ranges are settled first: they need more trips, and a
    # lockfile batch that hangs must not use up their time.
    pins_found = bad_ids(pins[:_MAX_PINS])
    found = bad_ids(list(dict.fromkeys((name, "") for name, _ in wanted.ranges)))()
    registry = look_up({name for name, _ in found})
    where: Dict[Pin, str] = {}
    again = []  # a range, as the version it resolves to
    for (name, spec), source in wanted.ranges.items():
        if (name, "") not in found:
            continue
        known = registry.get(name)
        version = _pick(spec, known) if known else ""
        if version:
            where.setdefault((name, version), source)
            again.append((name, version))
        else:
            report.unchecked.append(
                f"{name} shares its name with known malware ({found[name, ''][0]}), "
                + ("and is not on the public registry" if known == {} else "and the registry did not answer"))
    if again:
        found.update(bad_ids(list(dict.fromkeys(again)))())
    locked = pins_found()
    found.update(locked)
    where.update({pin: wanted.pins[pin] for pin in locked})
    registry.update(look_up({name for name, _ in locked if name not in registry}))

    for pin, source in where.items():
        ids = found.get(pin)
        name, version = pin
        if not ids:
            continue
        known = registry.get(name) if not REVIEWED_MALWARE & set(ids) else None
        if known and known["holder"] and re.fullmatch(r"0\.0\.\d+-security(\.\d+)?", version):
            continue  # `fs`, `http`: empty, npm's own, and in many ordinary projects
        ever = known.get("ever") if known else known
        if ever == {} or (ever and version not in ever and "unpublished" not in ever):
            report.unchecked.append(f"{name}@{version} shares its name with known malware ({ids[0]}), "
                                    "and was never on the public registry")
            continue
        report.malware.append((name, version, ids[0], source))
    return report
