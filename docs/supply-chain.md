# Supply Chain Enforcement

Prismor wraps your package manager so every install is evaluated before it runs. The `prismor` CLI intercepts the command, scores each package against live threat intelligence, then either passes through to the real package manager or blocks with a reason.

See [LLM frameworks without a runtime adapter](#llm-frameworks-without-a-runtime-adapter) for which LLM app frameworks and libraries have NVD advisory tracking and typosquat protection.

---

## Usage

```bash
prismor supplychain npm install express
prismor supplychain pip install requests numpy
prismor supplychain pnpm add lodash
prismor supplychain uv add fastapi
prismor supplychain cargo add serde
prismor supplychain go get github.com/some/pkg
```

Any command that isn't a recognised package install passes through transparently - so you can alias `npm` or `pip` to `prismor` without breakage.

```bash
# Alias-based transparent wrapping
alias npm="prismor supplychain npm"
alias pip="prismor supplychain pip"
```

---

## Output

```
  PRISMOR  supply chain  [npm]
  ────────────────────────────────────────────────────

  BLOCK  score 100  @tanstack/react-router  age 1d, 3 maintainers
             +100 @tanstack/* - 42 packages compromised May 11 2026 via CI/CD cache
                  poisoning. SLSA attestations do NOT protect against this.
             +100 known malicious payload referenced: router_init.js
             +50  Bun runtime execution in install script

  BLOCK  score  35  github:user/pkg
             +35 git/GitHub dependency bypasses registry, no version OSV can check

  ALLOW  score   0  express  age 5612d, 5 maintainers

  Blocked: @tanstack/react-router, github:user/pkg
  To override: add to supply_chain.allowlist in .prismor/policy.yaml
```

---

## Scoring

Each package is scored additively. IOC matches, known vulnerabilities and versions that can't be checked bypass the threshold and force a block regardless of total score (see [Only CVE-free versions install](#only-cve-free-versions-install)).

| Signal | Points |
|---|---|
| Known compromised package / IOC match | +100 (force block) |
| C2 domain in install script | +100 (force block) |
| Known malicious payload in install script | +100 (force block) |
| Bun runtime download in install script | +100 (force block) |
| Credential env var access in install script (`AWS_SECRET`, `GITHUB_TOKEN`, etc.) | +50 |
| Persistence write in install script (`.claude/settings.json`, `.vscode/tasks.json`) | +50 |
| Known vulnerability (OSV.dev) on the version being installed | +5 to +50 (force block) |
| git / GitHub dependency bypasses registry | +35 (force block) |
| tarball install bypasses registry | +25 (force block) |
| Package published < 2 days ago | +50 |
| Package published < 7 days ago | +35 |
| Package published < 30 days ago | +15 |
| Version being installed was released < 1 day ago and the package is < 30 days old | +60 |
| Version being installed is < 7 days old and adds an install script the previous release did not have, or on PyPI ships no wheel where the previous release did (package older than 30 days) | +40 |
| Package not found on the public registry (no custom registry) | +30 |
| Name resembles a popular package (typosquat) | +40 |
| Runs code at install: npm pre/postinstall script, or a PyPI release with no wheel | +20 |
| Single maintainer | +10 |
| Custom `--registry` flag | +10 |
| Local path dependency | +10 |
| Maintainer data unavailable | +8 |

**Verdicts:** `< 30` allow · `30–59` warn · `≥ 60` block

**Registry signals by ecosystem.** Package age, maintainer count and install
scripts come from the npm registry (npm, pnpm, yarn, bun). PyPI gives age and
whether a release ships a wheel; its maintainer count is a guess (1 when an
author is listed). For cargo, go, gem, composer and maven only the latest
version is read, so those installs are scored on OSV, the IOC list and
typosquatting. Install scripts are read for the version being installed.

**Known vulnerabilities (OSV.dev).** The version being installed is checked
against OSV: +50 critical, +30 high, +15 medium, +5 low, at most three
advisories. Any one of them blocks; the points rank how bad the version is.
Without a pinned version, the registry's latest version is used
(npm, PyPI, crates.io, RubyGems, Packagist and the Go proxy). When no version
can be resolved (Maven), only malicious-package advisories count, since every
historical advisory would otherwise score a current, patched package 100/100.

**Where the lookup goes, and what Prismor counts.** OSV questions go to
Prismor's cache of OSV (`assets.prismor.dev/osv/`) first and to `api.osv.dev`
when that does not answer. Prismor counts each lookup as ecosystem, package
name, version and result (clean, vulnerable or malicious) to see which packages
are checked and which are blocked. It stores nothing about who asked: no IP
address, device, user or organization. This is on for everyone and has no
setting of its own; `prismor deps --offline` and an offline machine make no
lookup at all.

The malware check on a plain project install (`npm install`, `npm ci`,
`pip install -r`) is different: it sends the project's full dependency list,
private package names included, straight to `api.osv.dev`, and Prismor neither
sees nor counts it. See [Bare installs](#bare-installs-npm-install-npm-ci-pip-install--r).

**Malicious packages block in every mode.** An install that matches the IOC
list or an OSV/GitHub malware advisory (`MAL-*`, CWE-506 "is malware") is the
safety floor, like `curl | bash`: the hook blocks it whatever `default_mode`
says, including under `prismor setup --recommended`. Merely vulnerable
versions follow the policy mode: the hook stops them in enforce mode and
records them in observe mode.

`prismor deps` runs the same OSV lookup over the exact versions in your
manifests and lockfiles (`--offline` skips it) and names the source of each
match: OSV.dev, the signed advisory feed, or the bundled IOC list.

---

## Only CVE-free versions install

The score ranks risk, but it does not decide alone whether a version is safe
to install. An install goes through only when OSV.dev confirms the exact
version being installed has no known vulnerability. Whatever the score, it
blocks when:

| Case | Example |
|---|---|
| The version has a known vulnerability, any severity | `npm install lodash@4.17.4` |
| OSV could not be reached, so the version is unverified | network down |
| The exact version is unknown | `express@^4`, `requests>=2`, `serde@1`, or a bare name while the registry is unreachable |
| The source is a git repo or tarball URL | `npm install github:user/repo` (a local path such as `pip install .` installs) |
| The agent's command names more packages than the hook checks (32) | split the install |

A bare package name is checked at the version the registry calls latest, which
is what the package manager installs. A blocked install suggests the newest
clean version where the registry lists versions (npm, PyPI).

`prismor supplychain` always stops a blocked install. The agent hook stops it
in enforce mode and records it in observe mode. To let a package through
anyway, add it to `supply_chain.allowlist` (it installs with a warning);
`settings.supply_chain_install_check: false` turns the hook's check off.

This covers packages named on the command line and versions pinned by a
manifest edit. Installs that read the manifest or lockfile are checked for known
malware only, as described next.

### Bare installs: `npm install`, `npm ci`, `pip install -r`

These name no package, so Prismor reads what they are about to fetch: every
entry in the lockfile, transitive ones included, and the direct dependencies in
the manifest, including workspace members. It covers npm, pnpm, yarn and bun
(`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`,
`bun.lock`), and requirements files given to `pip` or `uv pip` with `-r`.
`npm install express` in a project installs the rest of the project too, so the
same check runs there.

- **Known malware blocks** in every mode, in the hook and in `prismor supplychain`.
- **Vulnerable versions do not block here.** Most projects have some.
- **An unpinned range with no lockfile entry** (`"chalk": "^5"`) is judged by the
  version the registry would serve now. `chalk` had one malicious release, and
  that does not block the others.
- **The lookup goes straight to `api.osv.dev`**, not through Prismor's cache, so
  Prismor does not count or see a project's dependency list. OSV does see it: every
  name and version, private packages included.
- **An update** (`npm update`) is judged by the newest version it may fetch, not by
  the locked one.
- **No answer from OSV gives a warning**, so `npm ci` still works offline. The hook
  gives the check at most 4 seconds; a lockfile of 2,500 packages takes about one.
- **npm's empty placeholder packages** (`fs@0.0.1-security`) do not block, unless
  GitHub reviewed the name as malware, as with `crossenv`.
- A private package that shares its name with known malware gives a warning, when
  npm never had that name or that version.

Not checked before install: the dependencies of a package that no lockfile lists
yet, bun's binary `bun.lockb`, and installs by `uv sync`, `uv pip sync`,
`poetry install`, `pip install .`, `cargo`, `go`, `bundle install`,
`composer install` and `mvn`.
`prismor deps` makes the same malware check over all npm-family lockfiles and
requirements files in the workspace.

### Tools run once: `npx`, `dlx`, `bunx`, `create`, `uvx`

Only the tool's package is checked, not the words after it. If the project
already has the tool, `npx` and `bunx` run that copy, so nothing is looked up.
Otherwise the package is scored like an install, with one difference: a known
vulnerability, an open version (`npx eslint@8`) or an unreachable OSV gives a
warning, so `npx tsc` still works when a lookup fails. Known malware, code from
git or a URL, and a score of 60 or more are blocked.

The same rules apply to:

- **`npm create foo`** and the same command in yarn, pnpm and bun. The package
  checked is the one the tool downloads: `create-foo`, or `@scope/create` for
  `@scope`. `npm init -y` downloads nothing and is not checked.
- **`npm link foo`**, which installs `foo` when it is not linked yet.
- **`uvx`, `uv tool run`, `pipx run` and `uv run --with`**, including the
  packages added with `--with`.

A command started this way is checked too: `uv run pip install foo` is checked
like `pip install foo`.

---

## Supported Ecosystems

| Ecosystem | Commands intercepted |
|---|---|
| npm | `npm install` and its aliases (`npm i`, `npm add`, …), `npm update <pkg>`, `npx`, `npm exec`, `npm create <name>`, `npm link <pkg>` |
| pnpm | `pnpm install`, `pnpm add`, `pnpm i`, `pnpm update <pkg>`, `pnpm dlx`, `pnpx`, `pnpm create <name>` |
| yarn | `yarn add`, `yarn upgrade <pkg>`, `yarn up <pkg>`, `yarn dlx`, `yarn create <name>` |
| bun | `bun add`, `bun install`, `bun update <pkg>`, `bunx`, `bun x`, `bun create <name>` |
| pip | `pip install`, `pip3 install`, `python -m pip install`, `pipx install`, `pipx run` |
| uv | `uv add`, `uv pip install`, `uv tool install`, `uvx`, `uv tool run`, `uv run --with <pkg>` |
| poetry | `poetry add` |
| cargo | `cargo add`, `cargo install` |
| go | `go get`, `go install` |
| gem | `gem install`, `gem i`, `bundle add` |
| composer | `composer require`, `composer global require` |
| maven | `mvn dependency:get` |

---

## Threat Intelligence

The IOC database lives in [`supplychain/ioc.py`](../supplychain/ioc.py). It is checked before any registry call - IOC matches are immediate, not scored.

### Active advisories

**mini-shai-hulud - May 11, 2026** (attribution: TeamPCP)

GitHub Actions pwn-request against `TanStack/router` triggered a `pull_request_target` workflow with base repository permissions. The attacker poisoned the pnpm cache (1.1 GB entry) via malicious commit `79ac49ee`, extracted OIDC tokens directly from runner memory, then published backdoored packages with valid SLSA Build Level 3 attestations.

Affected packages (170+ total):

| Package | Ecosystem | Compromised versions |
|---|---|---|
| `@tanstack/*` | npm | all versions published May 11 2026 (42 packages) |
| `@opensearch-project/*` | npm | all versions published May 11 2026 |
| `@uipath/*` | npm | all versions published May 11 2026 (65 packages) |
| `@mistralai/mistralai` | npm | 1.7.1 - 2.2.4 |
| `mistralai` | PyPI | 2.4.6 (legitimate latest: 2.4.5) |
| `guardrails-ai` | PyPI | 0.10.1 (legitimate latest: 0.10.0) |

npm delivery: `preinstall` hook runs `setup.mjs`, downloads Bun runtime, executes `router_init.js` / `tanstack_runner.js` via `optionalDependencies` pointing to malicious GitHub commits.

PyPI delivery: payload injected into `__init__.py`, downloads `/tmp/transformers.pyz` on import.

Credential targets: GitHub tokens (`ghp_*`, `gho_*`, `ghs_*`), npm publish tokens (`npm_*`), AWS IAM (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), AWS instance metadata (`169.254.169.254`), HashiCorp Vault (`127.0.0.1:8200`), Kubernetes service accounts.

C2 infrastructure: `filev2.getsession.org` (Session Protocol exfiltration), `git-tanstack.com` (phishing domain, Cloudflare-flagged). Secondary C2 via GitHub GraphQL - encodes instructions in commit messages, exfiltrates via repo contents API.

Worm propagation: uses `createCommitOnBranch` GraphQL mutation to commit poisoned `.vscode/setup.mjs` and `.claude/setup.mjs` to feature branches, spreading to other developers who pull the branch.

Persistence: `.claude/settings.json`, `.claude/setup.mjs`, `.claude/router_runtime.js`, `.vscode/tasks.json`, `.vscode/setup.mjs`

Known payload hashes (SHA-256):
- `ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c` - `router_init.js`
- `ce7e4199506959fd7a71b64209b2c07b9c82e53a946aa7d78298dc9249230d01` - `tanstack_runner.js`

> Valid SLSA Build Level 3 attestations do **not** protect against this attack. The attacker held legitimate OIDC tokens at publish time. This is the first documented npm worm to produce valid SLSA attestations. Same threat actor (TeamPCP) was responsible for the March 2026 Trivy supply chain compromise.

References: [Prismor](https://prismor.dev/blog/tanstack-mistral-mini-shai-hulud-supply-chain) - [Snyk](https://snyk.io/blog/tanstack-npm-packages-compromised/) - [SafeDep](https://safedep.io/mass-npm-supply-chain-attack-tanstack-mistral/)

---

### Adding new IOCs

Open [`supplychain/ioc.py`](../supplychain/ioc.py) and add to the relevant section:

```python
# Compromised package version range
_COMPROMISED_VERSIONS["@scope/package"] = [
    {
        "min": "1.0.0", "max": "1.2.3",
        "attack": "attack-id-YYYY-MM-DD",
        "note": "brief description with reference",
    }
]

# Compromised namespace
_COMPROMISED_NAMESPACES["@scope/"] = {
    "attack": "attack-id-YYYY-MM-DD",
    "affected_date": "YYYY-MM-DD",
    "note": "brief description",
}

# C2 domain
C2_DOMAINS |= {"evil.example.com"}

# Install script pattern
_SCRIPT_PATTERNS.append((
    re.compile(r"evil\.example\.com", re.I),
    "C2 domain: evil.example.com",
    "CRITICAL",
))
```

---

## Config Hardening

Install-time scoring only fires when the install command actually goes through `prismor`. If something invokes `npm install` directly (a CI step, an IDE plugin, an agent that doesn't honour the alias), the runtime gate is bypassed.

`prismor supplychain harden` closes that gap by hardening the package manager's own config files. It runs before any install happens and applies settings the package manager itself enforces.

```bash
prismor supplychain harden              # apply hardening to the current directory
prismor supplychain harden --dry-run    # preview without writing
prismor supplychain harden <path>       # harden a specific project root
```

What it does for each ecosystem detected in the project root:

| File | Trigger | Settings applied |
|---|---|---|
| `.npmrc` | `package.json` present | `ignore-scripts=true`, `save-exact=true`, `audit=true` |
| `.yarnrc` | file present | `--ignore-scripts true` |
| `.yarnrc.yml` | file present | `enableScripts: false` |
| `pip.conf` | `requirements.txt` / `pyproject.toml` / `setup.py` / `setup.cfg` | `no-input=true`, `disable-pip-version-check=true` |
| `.cargo/config.toml` | `Cargo.toml` present | `[net] retry=2`, `git-fetch-with-cli=true` |

Existing keys are never overwritten — if you've already set `save-exact=false` for a reason, the hardener leaves it and reports it. New settings are appended under a `# prismor supplychain harden` comment so they're easy to identify and remove later.

### Why these settings

**`ignore-scripts` / `enableScripts: false`** is the single highest-impact rule. Every npm supply chain attack in [`supplychain/ioc.py`](../supplychain/ioc.py) — mini-shai-hulud, the AntV hijacked-maintainer wave, the PyPI mistralai/guardrails-ai variant — delivered its payload via a `preinstall` or `postinstall` hook. Disabling lifecycle scripts at the config layer neutralises that vector regardless of whether `prismor` is in the call path.

**`save-exact=true`** is the closest thing to age-gating that npm offers natively. With the default SemVer caret ranges, `npm install express` writes `"express": "^4.18.2"` and a fresh `npm install` on a teammate's machine can resolve to any 4.x version published since — including a hijacked one published an hour ago. Pinning exact versions means the lockfile is the source of truth and new versions only enter the project when someone explicitly bumps them.

**`git-fetch-with-cli=true`** for Cargo routes git dependencies through your system `git` binary instead of cargo's built-in libgit2 fetcher. This respects your existing `.gitconfig`, SSH agent, and credential helpers — and makes git-based supply chain probes (private repo enumeration, malformed URL handling) the responsibility of a more battle-tested tool.

### Hardening + runtime scoring

The config hardening and the runtime scorer are complementary, not redundant:

- **Hardening** narrows the attack surface for *any* install (`npm install` direct, CI, agent without alias).
- **Runtime scoring** still catches the things hardening can't: a published-2-days-ago malicious package that has no install scripts but is named to typosquat a popular library, or a package whose name matches the IOC database.

Run `prismor supplychain harden` once when bootstrapping a project, and use the `prismor` wrapper for installs. The two together give you both a static gate (what the package manager itself enforces) and a dynamic gate (what the prismor scorer rejects).

### Caveats

- `pip.conf` (`pip.ini` on Windows) is not auto-read from the project root. Activate with `export PIP_CONFIG_FILE=pip.conf` (PowerShell: `$env:PIP_CONFIG_FILE = "pip.ini"`) or place it at `$VIRTUAL_ENV/pip.conf` after creating the venv. The hardener prints this reminder.
- `ignore-scripts` will break packages that legitimately need install scripts (e.g. `node-gyp` native modules). Allow them per-package via `npm rebuild <pkg> --foreground-scripts` or pnpm's `onlyBuiltDependencies` allowlist in `package.json`.

---

## Architecture

```
prismor supplychain npm install express
         │
         ▼
supplychain/ecosystems/detector.py   - parse argv → InstallEvent
         │
         ▼
supplychain/ecosystems/metadata.py   - fetch registry metadata (npm / PyPI)
         │                             3s timeout, fail-open, 5-min cache
         ▼
supplychain/ioc.py                   - IOC check (package versions, namespaces)
         │                             check install script content for C2/patterns
         ▼
supplychain/scoring/engine.py        - additive signal scoring → allow/warn/block
         │
    ┌────┴─────┐
  block      allow/warn
    │              │
  exit 1      os.execv(npm, argv)   - replace process, transparent passthrough
```

The `prismor` binary at the repo root is a thin shebang wrapper over `supplychain/cli.py`. Non-install commands (`npm run build`, `pip freeze`, etc.) skip evaluation entirely and exec directly.

## LLM frameworks without a runtime adapter

For frameworks with no runtime adapter, coverage comes from two mechanisms in `supplychain/` and `scripts/pipeline/`:

- **Vulnerability lookups at install time.** `prismor supplychain <pm> install <pkg>` checks the version being installed against OSV and the signed IOC feed. `pipeline/fetch_nvd_intel.py` also tracks NVD CVEs for the names in its `KEYWORDS` list.
- **Typosquat checks** (`supplychain/scoring/typosquat.py`): an install name that is a near-miss of a popular package is flagged.

| Framework | NVD keyword | Typosquat target (PyPI) |
|---|---|---|
| LlamaIndex | ✅ | ✅ `llama-index` |
| AutoGen (classic) | ✅ | ✅ `pyautogen` |
| smolagents | ✅ | ✅ `smolagents` |
| Haystack | ✅ | ✅ `haystack-ai` |
| LiteLLM | — | ✅ `litellm` |
| Instructor | ✅ | ✅ `instructor` |
| DSPy | ✅ | ✅ `dspy` |
| Mirascope | ✅ | ✅ `mirascope` |
| Ollama | ✅ | ✅ `ollama` |
| Amazon Bedrock | ✅ | ✅ `boto3` |
| Langflow | ✅ | ✅ `langflow` |
| Promptfoo | ✅ | ✅ `promptfoo` |
| Gradio | ✅ | ✅ `gradio` |
| Flowise, Dify, OpenWebUI, LobeChat | ✅ | — (usually self-hosted, not installed with pip/npm) |
| Vapi, Inferable | ✅ | — (hosted platforms) |
| Goose | ✅ | — (ships as a binary) |

CrewAI, LangChain and Mastra have supply-chain coverage on top of their adapters; the two layers are independent.

**Deliberately not added:** `ai` (the Vercel AI SDK's npm package name) and `@mastra/core` are not typosquat targets. Both reduce to a 2–4 character comparison string (`ai`, `core`) after the scope is stripped, and checking names that short would flag many unrelated legitimate packages.

Runtime adapters (LangChain, CrewAI, OpenAI Agents and the rest) are covered in [frameworks-overview.md](frameworks-overview.md).
