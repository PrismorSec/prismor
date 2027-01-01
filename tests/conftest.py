"""Suite-wide isolation so a leak in one test cannot rewrite another's verdict.

Two classes of cross-test state used to make ``pytest tests/`` red in ways that
depended on which files ran before which — so the same test passed alone and
failed in the suite, and CI signal degraded to "count the failures and hope".

**1. Module-attribute leaks.** Several tests replaced a module function by plain
assignment (``approvals._identity.load_identity = lambda: ...``) instead of
``monkeypatch.setattr``, so the stub outlived the test for the rest of the
process. Two of those compounded into the headline symptom: one left the device
looking permanently enrolled to a fake org, another left a signed org policy
that denied ``Bash`` — after which every shell event evaluated as ``block``,
``ls -la`` included. ``_no_module_state_leaks`` snapshots every function and
method reachable from the imported ``prismor`` package, restores anything a test
replaced, and fails that test — so a leak is loud at its source instead of
silent three files later.

The snapshot walks module *objects*, not ``sys.modules`` names, because several
tests drop a module from ``sys.modules`` to force a fresh import (to reset a
module-level cache). Every module already holding ``from ... import identity as
_identity`` keeps the *old* object, so two live copies of one module exist and a
name-keyed guard would watch the wrong one.

**2. Ambient $HOME / $PRISMOR_HOME.** The enrollment, identity, signing and
ledger tests assume a not-enrolled machine with an empty event store. They
passed on CI and failed on any enrolled developer laptop, and inside a run they
leaked homes into each other — the shared sqlite ledger lives in $PRISMOR_HOME
(``store.get_data_dir`` ignores its workspace argument), so a file's tests
accumulated each other's rows. ``_isolated_prismor_home`` gives every test a
fresh $PRISMOR_HOME and restores the whole environment afterwards.

What it restores is not the developer's environment. ``pytest_configure`` swaps
in a throwaway $HOME and drops every ``PRISMOR_*`` variable for the life of the
process, because a thread can outlive its test: a Copilot Studio evaluation
abandoned at its deadline read the restored real home and uploaded the test's
events to the developer's own org.

Modules that deliberately provision their own vault at import time (the cloaking
tests build a $PRISMOR_HOME with registered secrets and hand ``os.environ``
straight to hook subprocesses) must keep it. Their import-time writes are
recorded per module by ``pytest_make_collect_report`` and replayed for that
module's tests, so declaring a home still works — it just no longer escapes into
the modules collected after it.

Framework adapter imports
-------------------------
Make the bundled framework adapters importable from a source checkout.

Installed, ``prismor.langchain`` and friends land inside the same ``prismor/``
package the runtime ships, so they are ordinary subpackages. In the repo they
live under ``adapters/<framework>/prismor/<framework>/`` instead — and since
``prismor/__init__.py`` exists (deliberately: it stops an unrelated installed
``prismor`` distribution from shadowing the repo-local runtime, see
PrismorSec/prismor#173), ``prismor`` is a regular package whose ``__path__``
does not grow when a new sys.path entry appears. Four adapter test modules
therefore failed at *collection* with ``No module named 'prismor.langchain'``
unless the extras happened to be pip-installed.

Extending ``__path__`` here fixes all of them in one place, before any test
module is imported. Each adapter directory also goes on ``sys.path`` so the
flat ``prismor_<framework>`` implementation modules the shims re-export from
resolve too. (PrismorSec/prismor#389)
"""
from __future__ import annotations

import atexit
import inspect
import os
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

# Ensure tests.conftest and conftest refer to the same module object
if __name__ in sys.modules:
    sys.modules.setdefault("tests.conftest", sys.modules[__name__])
    sys.modules.setdefault("conftest", sys.modules[__name__])

_ADAPTERS = Path(__file__).resolve().parent.parent / "adapters"


def _wire_adapters() -> None:
    import prismor

    for adapter in sorted(_ADAPTERS.iterdir()):
        shim_root = adapter / "prismor"
        if not shim_root.is_dir():
            continue  # non-Python adapter (vercel-ai, mastra)
        if str(adapter) not in sys.path:
            sys.path.insert(0, str(adapter))
        if str(shim_root) not in prismor.__path__:
            prismor.__path__.append(str(shim_root))


_wire_adapters()


# Environment keys this file owns: the agent's home plus every Prismor knob.
# Restored around every test, so nothing a test sets can reach the next one.
_ENV_PREFIX = "PRISMOR_"
# USERPROFILE is what `Path.home()` reads on Windows; sandboxing HOME alone let
# `install-hooks --scope global` write into the real ~/.claude/settings.json.
_ENV_EXTRA = ("HOME", "USERPROFILE")


def _tracked_env(env: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in env.items() if k.startswith(_ENV_PREFIX) or k in _ENV_EXTRA}


# Environment as pytest started, captured before any test module is imported.
_PRISTINE_ENV: Dict[str, str] = {}
# nodeid -> {env key: value or None} written while that module was imported.
_MODULE_ENV: Dict[str, Dict[str, Any]] = {}


def pytest_configure(config: pytest.Config) -> None:
    _snapshot_real_agent_configs()  # needs the real $HOME, so goes first
    _sandbox_process_env()
    _PRISTINE_ENV.update(_tracked_env(os.environ))


_SESSION_HOME = ""


def _sandbox_process_env() -> None:
    """Take the developer's identity and credentials out of the process.

    Per-test isolation alone is not enough: it restores the launch environment
    between tests, where import-time code, atexit hooks and background threads
    can still read it. Every ``PRISMOR_*`` variable goes, since several outrank
    $PRISMOR_HOME (``PRISMOR_AGENT_KEY``, ``PRISMOR_SECRETS_DIR``).
    """
    global _SESSION_HOME
    if _SESSION_HOME:
        return
    _SESSION_HOME = tempfile.mkdtemp(prefix="prismor-test-home-")
    # atexit runs after pool threads are joined, so stragglers still find it.
    atexit.register(shutil.rmtree, _SESSION_HOME, ignore_errors=True)
    for key in list(os.environ):
        if key.startswith(_ENV_PREFIX) and key != "PRISMOR_NO_UPDATE_CHECK":
            del os.environ[key]
    for key in _ENV_EXTRA:
        os.environ[key] = _SESSION_HOME
    # Installing hooks asks a real OpenCode whether it loads the plugin: seconds
    # and half a gigabyte per call. Tests that need one put a fake on PATH.
    os.environ["PATH"] = os.pathsep.join(
        d for d in os.environ.get("PATH", "").split(os.pathsep)
        if not d.replace(os.sep, "/").rstrip("/").endswith("/.opencode/bin"))
    # The warm hook server is on by default; a launcher run by a test would
    # leave one behind per temp home. tests/test_hookd.py turns it back on.
    os.environ["PRISMOR_HOOKD"] = "0"
    # These outrank $HOME for agent config dirs (Muse, Codex). CI runners set
    # XDG_CONFIG_HOME to the real ~/.config, so a sandboxed HOME was not enough.
    for key in ("XDG_CONFIG_HOME", "CODEX_HOME"):
        os.environ.pop(key, None)
    # An MDM-enrolled machine keeps its identity here, outside any $HOME.
    from prismor.runtime import system_install
    system_install.SYSTEM_DIR = Path(_SESSION_HOME) / "system"


# The developer's own agent configs. A test that installs hooks at global scope
# and escapes the home sandbox writes into these, and the hook it leaves points
# at a pytest temp dir that is deleted afterwards -- after which every tool call
# in the developer's next agent session fails. Snapshotted before any test
# runs; a test that changes one fails by name and the file is put back.
_REAL_AGENT_CONFIGS = (
    ".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json",
    ".codex/config.toml", ".cursor/hooks.json", ".gemini/settings.json",
    ".qwen/settings.json", ".copilot/hooks.json", ".config/muse/settings.json",
)
_REAL_CONFIG_SNAPSHOT: Dict[Path, Optional[bytes]] = {}
_REAL_HOMES_VAR = "_PYTEST_REAL_HOMES"


def _real_home_dirs() -> Set[Path]:
    # xdist workers inherit the controller's sandboxed $HOME, so the real homes
    # travel to them in a variable of their own.
    if os.environ.get(_REAL_HOMES_VAR):
        return {Path(h) for h in os.environ[_REAL_HOMES_VAR].split(os.pathsep)}
    homes = set()
    for key in _ENV_EXTRA:
        if os.environ.get(key):
            homes.add(Path(os.environ[key]))
    try:
        homes.add(Path.home())
    except RuntimeError:
        pass
    os.environ[_REAL_HOMES_VAR] = os.pathsep.join(map(str, homes))
    return homes


def _read_or_none(path: Path) -> Optional[bytes]:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _snapshot_real_agent_configs() -> None:
    for home in _real_home_dirs():
        for rel in _REAL_AGENT_CONFIGS:
            path = home / rel
            _REAL_CONFIG_SNAPSHOT[path] = _read_or_none(path)


def _restore_changed_real_configs() -> List[str]:
    changed = []
    for path, before in _REAL_CONFIG_SNAPSHOT.items():
        if _read_or_none(path) == before:
            continue
        changed.append(str(path))
        try:
            if before is None:
                path.unlink()
            else:
                path.write_bytes(before)
        except OSError:
            pass
    return changed


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector: pytest.Collector):
    """Record the env a test module writes while being imported.

    Wraps ``collector.collect()``, which is where a Module is imported, so the
    before/after diff is exactly that module's import-time declaration.
    """
    if not isinstance(collector, pytest.Module):
        yield
        return
    before = _tracked_env(os.environ)
    yield
    after = _tracked_env(os.environ)
    declared = {k: v for k, v in after.items() if before.get(k) != v}
    declared.update({k: None for k in before if k not in after})
    if declared:
        _MODULE_ENV[collector.nodeid] = declared


@pytest.fixture(autouse=True)
def _isolated_prismor_home(request: pytest.FixtureRequest, tmp_path_factory) -> Any:
    """Run every test against a fresh, not-enrolled $PRISMOR_HOME.

    The full environment is restored afterwards, so a test that sets a variable
    without cleaning up (a bare ``os.environ[...] = ...`` in ``setUp``) cannot
    change what the next test sees.
    """
    saved = dict(os.environ)

    for key in _tracked_env(os.environ):
        if key not in _PRISTINE_ENV:
            del os.environ[key]
    os.environ.update(_PRISTINE_ENV)  # includes the run-wide sandbox $HOME

    os.environ.pop("KUBECONFIG", None)  # the dev's kube context can't flip results
    os.environ["PRISMOR_HOME"] = str(tmp_path_factory.mktemp("prismor-home"))

    # A module that provisioned its own home at import time keeps it.
    module = getattr(request.node, "parent", None)
    while module is not None and not isinstance(module, pytest.Module):
        module = getattr(module, "parent", None)
    if module is not None:
        for key, value in _MODULE_ENV.get(module.nodeid, {}).items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        leaked = _restore_changed_real_configs()
        if leaked:
            pytest.fail(
                "test wrote outside its sandbox into the real agent config "
                f"{', '.join(leaked)} (restored)", pytrace=False)


# module-attribute leak guard

def _live_prismor_modules() -> List[types.ModuleType]:
    """Every live ``prismor`` module object, including copies orphaned from
    ``sys.modules`` by a test that popped the name to force a re-import but
    that other modules still hold a reference to."""
    import sys

    seen: set = set()
    found: List[types.ModuleType] = []
    stack = [
        m for name, m in list(sys.modules.items())
        if name.startswith("prismor") and isinstance(m, types.ModuleType)
    ]
    while stack:
        mod = stack.pop()
        if id(mod) in seen:
            continue
        seen.add(id(mod))
        found.append(mod)
        try:
            values = list(vars(mod).values())
        except Exception:      # a module mid-teardown has no usable __dict__
            continue
        for value in values:
            if (isinstance(value, types.ModuleType)
                    and getattr(value, "__name__", "").startswith("prismor")
                    and id(value) not in seen):
                stack.append(value)
    return found


# key -> (module object, module name, attribute name, class attribute name).
# Functions and methods only: data attributes stay outside the snapshot by
# design to avoid false positives on in-place mutated caches and dicts. A
# non-callable replaced by a mock is therefore not tracked by this guard —
# that is an intentional tradeoff for the leak class in #308.
_SnapKey = Tuple[types.ModuleType, str, str, Optional[str]]
_MISSING = object()
_BASELINE: Dict[_SnapKey, Any] = {}
_INDEXED_MODULE_IDS: Set[int] = set()

# Pre-indexed target slots for fast-path leak checking:
# (mod, mod_name, attr, cattr, pristine, key)
_CallableSlot = Tuple[types.ModuleType, str, str, Optional[str], Any, _SnapKey]
_SLOTS: List[_CallableSlot] = []


def _index_module(mod: types.ModuleType) -> None:
    if id(mod) in _INDEXED_MODULE_IDS:
        return
    _INDEXED_MODULE_IDS.add(id(mod))
    name = getattr(mod, "__name__", "?")
    try:
        items = list(vars(mod).items())
    except Exception:
        return
    for attr, value in items:
        if attr.startswith("__") and attr.endswith("__"):
            # PEP 649 (Python 3.14) gives an annotated module a real
            # FunctionType ``__annotate__`` that materialises lazily on
            # first annotation access, i.e. *after* the baseline snapshot.
            # Skipping module-level dunders here avoids 2 000+ spurious
            # teardown errors on 3.14+ boxes. The class branch below is
            # intentionally untouched, so a leaked PolicyEngine.__init__
            # is still caught.
            continue
        if isinstance(value, (types.FunctionType, types.BuiltinFunctionType)):
            key = (mod, name, attr, None)
            _BASELINE[key] = value
            _SLOTS.append((mod, name, attr, None, value, key))
        elif inspect.isclass(value) and getattr(value, "__module__", "").startswith("prismor"):
            class_key = (mod, name, attr, None)
            _BASELINE[class_key] = value
            _SLOTS.append((mod, name, attr, None, value, class_key))
            try:
                class_items = list(vars(value).items())
            except Exception:
                continue
            for cattr, cvalue in class_items:
                if isinstance(cvalue, (types.FunctionType, staticmethod, classmethod)):
                    key = (mod, name, attr, cattr)
                    _BASELINE[key] = cvalue
                    _SLOTS.append((mod, name, attr, cattr, cvalue, key))


def _ensure_indexed() -> None:
    """Index any live prismor modules that are not yet in _SLOTS."""
    needs_reindex = False
    for n, m in sys.modules.items():
        if n.startswith("prismor") and isinstance(m, types.ModuleType) and id(m) not in _INDEXED_MODULE_IDS:
            needs_reindex = True
            break
    if not needs_reindex and _SLOTS:
        return

    for mod in _live_prismor_modules():
        if id(mod) not in _INDEXED_MODULE_IDS:
            _index_module(mod)


def _snapshot_callables() -> Dict[_SnapKey, Any]:
    _ensure_indexed()
    return dict(_BASELINE)


def _resolve(key: _SnapKey) -> Tuple[Any, Optional[str]]:
    import sys

    mod, mod_name, attr, cattr = key
    target = sys.modules.get(mod_name, mod)
    if target is None:
        return None, None
    if cattr is None:
        return target, attr
    cls = inspect.getattr_static(target, attr, None)
    if cls is None:
        return None, None
    return cls, cattr


def _restore(key: _SnapKey, original: Any) -> str:
    mod, mod_name, attr, cattr = key
    target, target_attr = _resolve(key)
    label = f"{mod_name}.{attr}" + (f".{cattr}" if cattr else "")
    if target is not None and target_attr is not None:
        try:
            if original is _MISSING:
                if hasattr(target, target_attr):
                    delattr(target, target_attr)
            else:
                setattr(target, target_attr, original)
        except Exception:
            pass
    if mod is not None and mod is not target and cattr is None:
        try:
            if original is _MISSING:
                if hasattr(mod, attr):
                    delattr(mod, attr)
            else:
                setattr(mod, attr, original)
        except Exception:
            pass
    return label


def _snapshot_sys_modules() -> Dict[str, types.ModuleType]:
    import sys

    return {n: m for n, m in list(sys.modules.items()) if n.startswith("prismor")}


def _restore_sys_modules(before: Dict[str, types.ModuleType]) -> None:
    """Undo a test's re-import or addition of a ``prismor`` module.

    Several tests drop a module from ``sys.modules`` to reset a module-level
    cache. When that name is imported again a *second* module object appears,
    and every module that already did ``from ... import identity as _identity``
    keeps the first — so the process runs two live copies of one module and a
    ``monkeypatch.setattr`` lands on whichever copy the test happened to bind,
    which is not necessarily the one the runtime calls.

    Putting the original object back (on ``sys.modules`` and on its parent
    package, which is what ``from pkg import sub`` actually reads) keeps one
    canonical object per name, so patching a module means patching the module.
    """
    import sys

    # Remove modules added to sys.modules during the test
    for name in list(sys.modules.keys()):
        if name.startswith("prismor") and name not in before:
            sys.modules.pop(name, None)
            parent_name, _, leaf = name.rpartition(".")
            parent = sys.modules.get(parent_name) if parent_name else None
            if parent is not None and hasattr(parent, leaf):
                try:
                    delattr(parent, leaf)
                except Exception:
                    pass

    for name, original in before.items():
        if sys.modules.get(name) is original:
            continue
        sys.modules[name] = original
        parent_name, _, leaf = name.rpartition(".")
        parent = sys.modules.get(parent_name) if parent_name else None
        if parent is not None and getattr(parent, leaf, None) is not original:
            try:
                setattr(parent, leaf, original)
            except Exception:
                pass


def pytest_collection_finish(session: pytest.Session) -> None:
    _ensure_indexed()


@pytest.fixture(autouse=True)
def _no_module_state_leaks() -> Any:
    """Fail the test that leaves a patched ``prismor`` function behind.

    ``monkeypatch.setattr`` / ``mock.patch`` undo themselves and never trip this;
    a bare ``module.func = lambda: ...`` does. The original is put back either
    way, so one offender cannot cascade into the rest of the run.
    """
    _ensure_indexed()
    modules_before = _snapshot_sys_modules()
    try:
        yield
    finally:
        _restore_sys_modules(modules_before)
        _ensure_indexed()
        leaked = []
        for idx, (mod, mod_name, attr, cattr, pristine, key) in enumerate(_SLOTS):
            if cattr is None:
                try:
                    current = vars(mod).get(attr, _MISSING)
                except Exception:
                    try:
                        current = getattr(mod, attr, _MISSING)
                    except Exception:
                        current = _MISSING
            else:
                try:
                    cls = vars(mod).get(attr, None)
                except Exception:
                    try:
                        cls = getattr(mod, attr, None)
                    except Exception:
                        cls = None
                if cls is None:
                    current = _MISSING
                else:
                    try:
                        current = vars(cls).get(cattr, _MISSING)
                    except Exception:
                        try:
                            current = getattr(cls, cattr, _MISSING)
                        except Exception:
                            current = _MISSING
            original_baseline = _BASELINE.get(key, pristine)
            if current is original_baseline:
                if pristine is not original_baseline:
                    _SLOTS[idx] = (mod, mod_name, attr, cattr, original_baseline, key)
                continue

            if current is not pristine:
                leaked.append(_restore(key, original_baseline))
                # Check whether the restore actually took. If it failed (e.g.
                # target rejected setattr or was an unrestorable mock/type),
                # re-seed this slot's pristine with the post-restore value so
                # this leak does not cascade into subsequent tests.
                if cattr is None:
                    try:
                        current_after = vars(mod).get(attr, _MISSING)
                    except Exception:
                        try:
                            current_after = getattr(mod, attr, _MISSING)
                        except Exception:
                            current_after = _MISSING
                else:
                    try:
                        cls_after = vars(mod).get(attr, None)
                    except Exception:
                        try:
                            cls_after = getattr(mod, attr, None)
                        except Exception:
                            cls_after = None
                    if cls_after is None:
                        current_after = _MISSING
                    else:
                        try:
                            current_after = vars(cls_after).get(cattr, _MISSING)
                        except Exception:
                            try:
                                current_after = getattr(cls_after, cattr, _MISSING)
                            except Exception:
                                current_after = _MISSING
                if current_after is not original_baseline:
                    _SLOTS[idx] = (mod, mod_name, attr, cattr, current_after, key)

        if leaked:
            leaked = sorted(leaked)
            pytest.fail(
                "test leaked patched module state (restored, but fix the test): "
                + ", ".join(leaked)
                + "\nUse monkeypatch.setattr / mock.patch instead of assigning to a "
                  "module attribute, so the patch is undone when the test ends.",
                pytrace=False,
            )



@pytest.fixture(autouse=True)
def _no_real_unlock_anchor(tmp_path_factory, monkeypatch) -> Any:
    """Keep tests off the machine's real root-owned unlock anchor: a dev who ran
    `prismor unlock --harden` would otherwise fail every password check here."""
    from prismor.runtime import unlock
    monkeypatch.setattr(unlock, "_ANCHOR_DIR", tmp_path_factory.mktemp("no-anchor") / "absent")
