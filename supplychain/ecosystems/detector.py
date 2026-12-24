"""Install command parser — turns argv into a structured InstallEvent.

Supports: npm, pnpm, yarn, bun, pip, pip3, uv, poetry, cargo, go,
gem / bundle add (RubyGems), composer require (Packagist) and
mvn dependency:get (Maven). Gradle has no "add a dependency" command --
those land via build-file edits -- so it is not an install command here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class PackageSpec:
    raw: str          # as given by user, e.g. "express", "github:user/repo"
    name: str         # normalized name without version, e.g. "express", "@scope/pkg"
    source: str       # "registry" | "git" | "tarball" | "local"
    version: str = "" # user-requested version extracted from raw, e.g. "2.4.6"


@dataclass
class InstallEvent:
    ecosystem: str            # "npm", "pip", "cargo", etc.
    argv: List[str]           # original full argv passed to immunity
    packages: List[PackageSpec]
    custom_registry: Optional[str] = None


# (binary, subcommand) -> ecosystem
_INSTALL_MAP: Dict[tuple, str] = {
    ("npm", "install"): "npm",
    ("npm", "i"): "npm",
    ("npm", "add"): "npm",
    ("pnpm", "install"): "pnpm",
    ("pnpm", "add"): "pnpm",
    ("pnpm", "i"): "pnpm",
    ("yarn", "add"): "yarn",
    ("bun", "add"): "bun",
    ("bun", "install"): "bun",
    ("pip", "install"): "pip",
    ("pip3", "install"): "pip",
    ("uv", "add"): "uv",
    ("uv pip", "install"): "uv",
    ("poetry", "add"): "pip",
    ("cargo", "add"): "cargo",
    ("cargo", "install"): "cargo",
    ("go", "get"): "go",
    ("go", "install"): "go",
    ("gem", "install"): "gem",
    ("gem", "i"): "gem",
    ("bundle", "add"): "gem",
    ("bundler", "add"): "gem",
    ("composer", "require"): "composer",
    ("composer", "req"): "composer",
    # mvn dependency:get is parsed by _detect_maven (goal can follow options).
}

# First words that only lead to the real subcommand: `yarn global add`.
_SUBGROUPS: Dict[tuple, str] = {
    ("uv", "pip"): "uv pip",
    ("uv", "tool"): "uv pip",
    ("yarn", "global"): "yarn",
    ("composer", "global"): "composer",
}

# Per-ecosystem flags that consume the next token, instead of _VALUE_FLAGS.
_ECO_VALUE_FLAGS: Dict[str, frozenset] = {
    # gem install NAME -v 1.2.3 ; bundle add NAME --version "~> 1.2" --group dev
    "gem": frozenset({
        "-v", "--version", "-s", "--source", "-i", "--install-dir",
        "-n", "--bindir", "-g", "--group", "--require", "--path", "--git",
        "--github", "--branch", "--ref", "--platform", "-P", "--trust-policy",
    }),
    "composer": frozenset({"-d", "--working-dir"}),
    "maven": frozenset({"-f", "--file", "-s", "--settings", "-P",
                        "--activate-profiles", "-pl", "--projects", "-gs",
                        "--global-settings", "-l", "--log-file"}),
    # `cargo add` and `cargo install`. `--config` is left out on purpose: its
    # value can redirect or patch crates.io, so it is still refused, not skipped.
    "cargo": frozenset({
        "-F", "--features", "-p", "--package", "-m", "--manifest-path",
        "--lockfile-path", "--rename", "--target", "--target-dir", "--base",
        "--branch", "--tag", "--rev", "--root", "--bin", "--example",
        "--profile", "-j", "--jobs", "--message-format", "--color", "-Z",
    }),
    # npm, pnpm, yarn, bun and go: a flag that changes what code is fetched or
    # run (a config file, a proxy, a shell, go's -toolexec) is left out on
    # purpose, so its value is still checked. Never add one here.
    "npm": frozenset((
        "--workspace -w --prefix -C --userconfig --omit --include --only --also --cache --cache-min --cache-max "
        "--cpu --os --libc --save-prefix --install-strategy --loglevel --location -L --otp --audit-level --depth "
        "--fetch-retries --fetch-retry-factor --fetch-retry-maxtimeout --fetch-retry-mintimeout "
        "--maxsockets --lockfile-version --logs-max --noproxy --scope").split()),
    "pnpm": frozenset((
        "--filter -F --filter-prod --dir -C --prefix --lockfile-dir --modules-dir --virtual-store-dir --store-dir "
        "--cache-dir --global-dir --global-bin-dir --cpu --os --libc --save-prefix --save-catalog-name --loglevel "
        "--reporter --child-concurrency --network-concurrency --fetch-retries --fetch-retry-factor "
        "--fetch-retry-maxtimeout --fetch-retry-mintimeout --fetch-timeout --node-linker --package-import-method "
        "--hoist-pattern --public-hoist-pattern --workspace-packages --noproxy --minimum-release-age "
        "--minimum-release-age-exclude").split()),
    "yarn": frozenset((
        "--cwd --modules-folder --cache-folder --preferred-cache-folder --global-folder --link-folder --mutex "
        "--network-timeout --network-concurrency --otp --prefix --mode").split()),
    "bun": frozenset((
        "--cwd --cache-dir --backend --concurrent-scripts --network-concurrency --omit --linker --cpu --os --libc "
        "-F --minimum-release-age").split()),
    "go": frozenset((
        "-C -p -covermode -coverpkg -asmflags -buildmode -compiler -gccgoflags -gcflags -installsuffix -ldflags "
        "-mod -pgo -tags").split()),
}

# Flags that some npm and bun versions do not know. Those read the next word as a
# package, so it is skipped only when it is a value the flag accepts.
_CPUS = "arm|arm64|ia32|loong64|mips|mipsel|ppc64|riscv64|s390x|x64"
_SYSTEMS = "aix|android|darwin|freebsd|linux|netbsd|openbsd|sunos|win32"
_KNOWN_VALUES: Dict[str, str] = {
    "--omit": "dev|optional|peer", "--include": "prod|dev|optional|peer",
    "--cpu": _CPUS, "--os": _SYSTEMS, "--libc": "glibc|musl",
    "--install-strategy": "hoisted|nested|shallow|linked", "--linker": "hoisted|isolated",
    "--location": "global|user|project", "-L": "global|user|project", "--lockfile-version": "[1-3]",
    "--concurrent-scripts": r"\d+", "--network-concurrency": r"\d+", "--minimum-release-age": r"\d+",
}

# Flags that never take a following flag as their value. After any other flag, a
# second flag may be the first one's value, so the word after it is checked, not
# skipped. A flag missing here costs one check too many, never one too few.
_SWITCHES: Dict[str, frozenset] = {
    "npm": frozenset((
        "-a --all --allow-same-version --audit --bin-links --color --commit-hooks --dev --dry-run --engine-strict -f "
        "--force --foreground-scripts --format-package-lock --fund -g --global --global-style --if-present "
        "--ignore-scripts --include-workspace-root --iwr --install-links --json --legacy-bundling --legacy-peer-deps "
        "--link -l --long --offline --optional --package-lock --package-lock-only -p --parseable --porcelain "
        "--prefer-dedupe --prefer-offline --prefer-online --production --progress -S --save -B --save-bundle -D "
        "--save-dev -E --save-exact -O --save-optional --save-peer -P --save-prod --shrinkwrap --strict-peer-deps "
        "--strict-ssl --timing --unicode --update-notifier --workspaces --ws --workspaces-update -y --yes -n --local "
        "-s --silent -q --quiet --verbose -d -dd -ddd").split()),
    "pnpm": frozenset((
        "--aggregate-output --color --engine-strict --fail-if-no-match -f --force -g --global --hoist --ignore-pnpmfile "
        "--ignore-scripts --ignore-workspace --ignore-workspace-root-check --include-workspace-root "
        "--link-workspace-packages --lockfile --lockfile-only --offline --optional -p --parseable --prefer-offline "
        "--production --prod -P -r --recursive -S --save -D --save-dev --dev -E --save-exact -O --save-optional "
        "--save-peer --save-prod --save-catalog --save-workspace-protocol --shamefully-hoist "
        "--shared-workspace-lockfile --side-effects-cache --stream --strict-peer-dependencies --unsafe-perm "
        "--use-stderr --verify-store-integrity --workspace -w --workspace-root -s --silent -q --quiet --verbose -d"
        ).split()),
    "yarn": frozenset((
        "--verbose --offline --prefer-offline --enable-pnp --pnp --disable-pnp --strict-semver --json "
        "--ignore-scripts --har --ignore-platform --ignore-engines --ignore-optional --force --skip-integrity-check "
        "--check-files --bin-links --flat --prod --production --lockfile --pure-lockfile --frozen-lockfile "
        "--update-checksums --link-duplicates --emoji -s --silent --progress --non-interactive "
        "--scripts-prepend-node-path --node-version-check --focus -W --ignore-workspace-root-check -D --dev -P --peer "
        "-O --optional -E --exact -T --tilde -A --audit --default-rc -C --caret -F --fixed --prefer-dev -i "
        "--interactive --cached").split()),
    "bun": frozenset((
        "-y --yarn -p --production --save --dry-run --frozen-lockfile -f --force --cache --silent --quiet --verbose "
        "--progress --summary --verify --offline --prefer-offline --ignore-scripts --trust -g --global "
        "--save-text-lockfile --lockfile-only --use-system-ca --use-openssl-ca --use-bundled-ca -d --dev -D "
        "--save-dev --optional --peer --save-prod -E --exact -a --analyze --only-missing --catalog").split()),
    "go": frozenset((
        "-a -n -race -msan -asan -cover -v -work -x -json -linkshared -modcacherw -trimpath -buildvcs -t -u -d "
        "-tool -insecure").split()),
}

# Flags whose value is a non-default package source (custom registry). `-s` is
# --silent in npm, pnpm and yarn; `--reg` is npm's short form of --registry.
_SOURCE_FLAGS = {"--registry", "-s", "--source", "--repository", "--index"}
_REGISTRY_FLAGS = {"--registry", "--reg"}
# Flags that take the package from a checkout or a folder, not the registry.
_DIRECT_SOURCE_FLAGS: Dict[str, Dict[str, str]] = {
    "gem": {"--git": "git", "--github": "git"},
    "cargo": {"--git": "git", "--path": "local"},
}
# Flags that carry the version. cargo's `-v` is --verbose; `--vers` is its alias.
_VERSION_FLAGS: Dict[str, frozenset] = {
    "gem": frozenset({"-v", "--version"}),
    "cargo": frozenset({"--version", "--vers"}),
    "npm": frozenset({"--tag"}),
}
_MAVEN_BINARIES = {"mvn", "mvnw", "mvn.cmd", "mvnw.cmd"}

# pip and uv flags that consume the next token, with _PIP_VALUE_FLAGS below.
_VALUE_FLAGS = {
    "--registry", "--workspace", "-C", "--prefix", "--userconfig",
    "--requirement",
    "--target",
    "--index-url",
    "--extra-index-url",
    "--config-file",
}

# pip / uv / poetry flags whose value is a path or version, never a package:
# `uv pip install --python .venv/bin/python X` must not score the interpreter path.
_PIP_VALUE_FLAGS = frozenset({
    "-r", "-t", "-i",
    "--python", "-p", "--python-version", "--python-platform",
    "--constraint", "--override", "--cache-dir", "--root", "--src",
    "--platform", "--abi", "--implementation", "--target", "--prefix",
})


def _classify_source(raw: str) -> str:
    if raw.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")):
        return "git"
    if raw.startswith(("http://", "https://")) and re.search(r"\.(tgz|tar\.gz|zip)($|\?)", raw):
        return "tarball"
    if raw in (".", "..") or raw.startswith(("./", "../", "/")) or raw.startswith("file:"):
        return "local"
    return "registry"


def _normalize_name(raw: str, ecosystem: str) -> str:
    """Strip version specifier from a registry package name."""
    if ecosystem in ("npm", "pnpm", "yarn", "bun"):
        # @scope/name@version → @scope/name
        if raw.startswith("@"):
            bare = raw[1:].split("@")[0]
            return "@" + bare
        return raw.split("@")[0]
    elif ecosystem in ("pip", "uv"):
        m = re.match(r"^([A-Za-z0-9_.-]+)", raw)
        return m.group(1) if m else raw
    elif ecosystem == "cargo":
        return raw.split("@")[0]
    elif ecosystem == "gem":
        # gem install rails:7.1.3  → rails
        return raw.split(":")[0]
    elif ecosystem == "composer":
        # vendor/pkg:^1.2  vendor/pkg=1.2.3  "vendor/pkg 1.2.3"  → vendor/pkg
        return re.split(r"[:= ]", raw, maxsplit=1)[0].lower()
    elif ecosystem == "maven":
        # groupId:artifactId[:version[:packaging[:classifier]]] → groupId:artifactId
        return ":".join(raw.split(":")[:2])
    # go: module path, without the @version / @latest query
    return raw.split("@")[0]


def _extract_version(raw: str, ecosystem: str) -> str:
    """Extract the user-requested version from a package spec string.

    Returns an empty string when no version is pinned so the caller can
    fall back to whatever the registry reports.

    Only an exact version counts as pinned. A partial or range spec
    (`pkg@1`, `pkg@^1.2`, `pkg==1.*`) is not a version OSV can match, so it is
    treated like an unpinned install (#599).
    """
    if ecosystem in ("pip", "uv"):
        # pip: pkg==1.2.3  pkg>=1.0  pkg~=1.0  pkg[extra]==1.0
        m = re.search(r'==([A-Za-z0-9._-]+)(?![\w.*])', raw)
        return m.group(1) if m else ""
    if ecosystem in ("npm", "pnpm", "yarn", "bun", "cargo"):
        # @scope/pkg@1.2.3  pkg@1.2.3  crate@1.2.3
        parts = raw.lstrip("@").split("@")
        version = parts[1] if len(parts) > 1 else ""
        return version if re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?', version) else ""
    if ecosystem == "go":
        # module@v1.2.3 → 1.2.3 (OSV and the go proxy take it without the v)
        version = raw.partition("@")[2]
        version = version[1:] if version[:1] == "v" else version
        return version if re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?', version) else ""
    if ecosystem in ("gem", "composer", "maven"):
        if ecosystem == "gem":
            parts = raw.split(":", 1)
        elif ecosystem == "composer":
            parts = re.split(r"[:= ]", raw, maxsplit=1)
        else:
            parts = raw.split(":")[2:3]
            parts = ["", parts[0]] if parts else []
        version = parts[1].strip() if len(parts) > 1 else ""
        version = version[1:] if ecosystem == "composer" and version[:1] == "v" else version
        # Maven versions are often two-part (guava 33.0-jre); gem/composer
        # need the full x.y.z to be an exact pin rather than a prefix.
        parts_re = r'{1,3}' if ecosystem == "maven" else r'{2,3}'
        exact = r'\d+(?:\.\d+)' + parts_re + r'(?:[-.][0-9A-Za-z.-]+)?'
        return version if re.fullmatch(exact, version) else ""
    return ""


_PY_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_PIP_RE = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$")
# `-m pip`, `-mpip` or `-Im pip`: the module python runs.
_PY_MODULE_RE = re.compile(r"^-[bBdEhiIOPqRsSuvVx]*m(.*)$")


def _python_module_argv(args: List[str]) -> Optional[List[str]]:
    """``["pip", "install", ...]`` for python's own ``[flags] -m pip install ...``."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        m = _PY_MODULE_RE.match(args[i])
        if m:
            return [m.group(1), *args[i + 1:]] if m.group(1) else args[i + 1:]
        if args[i].startswith("-c"):
            return None
        i += 2 if args[i] in ("-W", "-X") else 1
    return None


def _canonical_argv(argv: List[str]) -> List[str]:
    """Same install, other spellings: `python3 -m pip`, `/usr/bin/pip3.12`,
    `pipx install`. Without this `python3 -m pip install <typosquat>` went
    straight past the gate that `pip install <typosquat>` hits."""
    if not argv:
        return argv
    binary = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    binary = re.sub(r"\.(exe|cmd|bat)$", "", binary)
    if _PY_RE.match(binary) or binary == "py":
        module = _python_module_argv(argv[1:])
        if module:
            return _canonical_argv(module)
    if _PIP_RE.match(binary) or binary == "pipx":
        return ["pip", *argv[1:]]
    return [binary, *argv[1:]]


_PASSTHROUGH_TOOLS = {"npx", "pnpx", "bunx", "pipx", "node", "deno", "corepack", "python", "python3", "py",
                      "gradle", "gradlew", "rustc", "rustup", "pdm", "pipenv", "conda", "mamba"}


def is_known_manager(argv: List[str]) -> bool:
    """True when argv[0] is a package manager (or its runner) this wrapper handles."""
    if not argv:
        return False
    first = _canonical_argv(argv)[0]
    managers = {b for b, _ in _INSTALL_MAP} | {re.sub(r"\.(exe|cmd|bat)$", "", b) for b in _MAVEN_BINARIES}
    return first in managers or first in _PASSTHROUGH_TOOLS or bool(_PY_RE.match(first))


def _find_install(binary: str, args: List[str]) -> Optional[tuple]:
    """``(ecosystem, args without the subcommand)``, or None if not an install.

    Global flags may come first: `pip -q install`, `pnpm --filter web add`. Not
    every manager's flags are known, so one plain word after a flag may be that
    flag's value. A wrong guess checks a package too many, never one too few.
    """
    flags: List[str] = []
    maybe_value = False
    for i, arg in enumerate(args):
        word = arg.lower()
        if arg.startswith("+"):  # cargo's toolchain
            maybe_value = False
        elif arg.startswith("-"):
            # "=" closes the flag, so it cannot swallow the first package later.
            flags.append(arg if "=" in arg else f"{arg}=")
            maybe_value = "=" not in arg
        elif (binary, word) in _INSTALL_MAP:
            return _INSTALL_MAP[(binary, word)], flags + args[i + 1:]
        elif (binary, word) in _SUBGROUPS:
            binary, maybe_value = _SUBGROUPS[(binary, word)], False
        elif (binary, word) == ("yarn", "workspace"):
            flags.append("--workspace=")
            maybe_value = True  # its name comes next
        elif maybe_value:
            flags[-1] += arg
            maybe_value = False
        else:
            return None
    return None


def _is_switch(flag: str, switches: frozenset) -> bool:
    """`--force`, `--no-force`, `-f` or `-gf`, for the known switches."""
    if flag.startswith("--"):
        return flag in switches or (flag.startswith("--no-") and f"--{flag[5:]}" in switches)
    return flag in switches or (len(flag) > 2 and all(f"-{c}" in switches for c in flag[1:]))


def detect_install(argv: List[str]) -> Optional[InstallEvent]:
    """Parse argv (e.g. ['npm', 'install', 'express']) → InstallEvent or None.

    Returns None if the command is not a recognised package install.
    Returns an InstallEvent with empty packages if it's a manifest-only install
    (e.g. bare 'npm install' with no package names specified).
    """
    argv = _canonical_argv(argv)
    if len(argv) < 2:
        return None

    binary = argv[0].lower()
    if binary.replace("\\", "/").rsplit("/", 1)[-1] in _MAVEN_BINARIES:
        return _detect_maven(argv)

    found = _find_install(binary, argv[1:])
    if found is None:
        return None
    eco, rest = found

    # The newer ecosystems get only their own value flags: pip's `-r`/`-i`
    # mean something else to gem (`-r` is --remote and takes no value).
    value_flags = _ECO_VALUE_FLAGS.get(eco, _VALUE_FLAGS)
    if eco in ("pip", "uv"):
        value_flags = value_flags | _PIP_VALUE_FLAGS
    switches = _SWITCHES.get(eco)
    source_flags = _SOURCE_FLAGS if eco in _ECO_VALUE_FLAGS and switches is None else _REGISTRY_FLAGS

    packages: List[PackageSpec] = []
    custom_registry: Optional[str] = None
    flag_version = before = ""
    direct_flags = _DIRECT_SOURCE_FLAGS.get(eco, {})
    direct_source = location = ""
    skip_next = maybe_value = options_ended = False

    for i, arg in enumerate(rest):
        if skip_next:
            skip_next = maybe_value = False
            continue

        flag, eq, value = arg.partition("=")
        has_next = i + 1 < len(rest)
        if switches is not None:
            if eco == "go" and flag.startswith("--"):
                flag = flag[1:]  # go reads --tags as -tags
            elif has_next and rest[i + 1].startswith("-") and eco != "go":
                has_next = False  # not every flag takes a flag as its value
            unsure = maybe_value or options_ended
            bare_flag = arg.startswith("-") and not eq
            options_ended = options_ended or arg == "--"
            maybe_value = bare_flag and not _is_switch(flag, switches)
            if unsure and bare_flag:
                continue
        if arg.startswith("-") and eq and flag in source_flags:
            custom_registry = value
        elif arg in source_flags and has_next:
            custom_registry = rest[i + 1]
            skip_next = True
        elif eco == "npm" and flag == "--before" and (eq or has_next):
            skip_next = not eq
            before = value if eq else rest[i + 1]
        elif flag in _VERSION_FLAGS.get(eco, ()):
            if eq:
                flag_version = value
            elif has_next:
                flag_version = rest[i + 1]
                skip_next = True
        elif flag in direct_flags:
            # bundle add NAME --git URL / --github user/repo ; cargo install --path DIR
            skip_next = not eq and has_next
            direct_source = direct_flags[flag]
            location = rest[i + 1] if skip_next else value
        elif flag in value_flags and not eq and has_next:
            # cargo's --bin, --example, --target and -p may come without a value.
            skip_next = eco != "cargo" or not rest[i + 1].startswith("-")
            if eco in ("npm", "bun") and flag in _KNOWN_VALUES:
                skip_next = bool(re.fullmatch(_KNOWN_VALUES[flag], rest[i + 1]))
        elif arg.startswith("-"):
            pass  # other flag, ignore
        elif eco == "composer" and "/" not in arg:
            # `composer require vendor/pkg 1.2.3`, or a platform package
            # (php, ext-json) that never comes from the registry.
            if packages and not packages[-1].version and re.match(r"^[v\d]", arg):
                prev = packages[-1]
                packages[-1] = PackageSpec(raw=prev.raw, name=prev.name, source=prev.source,
                                           version=_extract_version(f"{prev.name}:{arg}", eco))
        else:
            source = _classify_source(arg)
            name = _normalize_name(arg, eco) if source == "registry" else arg
            version = _extract_version(arg, eco) if source == "registry" else ""
            packages.append(PackageSpec(raw=arg, name=name, source=source, version=version))

    if direct_source:
        # With no name given (`cargo install --git URL`) the location is the
        # package: an empty list would let the install run unchecked.
        named = [(p.raw, p.name) for p in packages] or [(location, location)]
        packages = [PackageSpec(raw=raw, name=name, source=direct_source) for raw, name in named]
    elif eco == "npm" and (before or flag_version):
        # npm picks the version, so this is never an exact one: --tag applies to
        # a bare name, --before to every name without an exact version.
        query = f"before {before}" if before else flag_version
        packages = [PackageSpec(raw=f"{p.name}@{query}", name=p.name, source=p.source)
                    if p.source == "registry" and not p.version and (before or p.raw == p.name) else p
                    for p in packages]
    elif flag_version and (eco == "cargo" or len(packages) == 1):
        # cargo applies --version to every crate named; gem takes it for one only.
        sep = "@" if eco == "cargo" else ":"
        version = _extract_version(f"x{sep}{flag_version}", eco)
        # An inexact -v (`~> 7.1`) stays on raw, so it reads as a range, not a bare name.
        packages = [p if p.version else
                    PackageSpec(raw=p.raw if version else f"{p.raw}{sep}{flag_version}",
                                name=p.name, source=p.source, version=version)
                    for p in packages]

    return InstallEvent(
        ecosystem=eco,
        argv=argv,
        packages=packages,
        custom_registry=custom_registry,
    )


def _detect_maven(argv: List[str]) -> Optional[InstallEvent]:
    """``mvn [opts] dependency:get -Dartifact=g:a:v [-DremoteRepositories=url]``.

    Also accepts the split ``-DgroupId= -DartifactId= -Dversion=`` form and the
    fully-qualified goal. Any other mvn invocation (build, test) is not an
    install.
    """
    goals = {"dependency:get", "org.apache.maven.plugins:maven-dependency-plugin:get"}
    if not any(a in goals or (a.startswith("org.apache.maven.plugins:maven-dependency-plugin:")
                              and a.endswith(":get")) for a in argv[1:]):
        return None
    props: Dict[str, str] = {}
    for arg in argv[1:]:
        if arg.startswith("-D") and "=" in arg:
            key, _, value = arg[2:].partition("=")
            props[key] = value
    raw = props.get("artifact", "")
    if not raw and props.get("groupId") and props.get("artifactId"):
        raw = f"{props['groupId']}:{props['artifactId']}"
        if props.get("version"):
            raw += f":{props['version']}"
    packages: List[PackageSpec] = []
    if ":" in raw:
        packages.append(PackageSpec(raw=raw, name=_normalize_name(raw, "maven"),
                                    source="registry", version=_extract_version(raw, "maven")))
    repo = props.get("remoteRepositories") or props.get("repoUrl")
    return InstallEvent(ecosystem="maven", argv=argv, packages=packages,
                        custom_registry=repo or None)
