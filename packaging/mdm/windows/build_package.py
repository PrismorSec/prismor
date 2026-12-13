"""Build the Prismor Windows MDM package (a folder and a .zip) on any host.

    python packaging/mdm/windows/build_package.py dist/prismor-X.whl out/ [--compile-with PY312]

The folder is what Intune's IntuneWinAppUtil wraps into a .intunewin
(setup file: install.ps1); see make_intunewin.ps1. SCCM and GPO deploy it
as-is.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
#: What WSL distros run Prismor with: ``wsl.py`` symlinks /usr/local/bin/prismor here.
LINUX_LAUNCHER = '#!/bin/sh\nexec /opt/prismor/current/bin/python3 -m prismor.runtime.immunity_cli "$@"\n'
SCRIPTS = ("install.ps1", "uninstall.ps1", "detect.ps1", "remediation-detect.ps1",
           "remediation-fix.ps1", "prismor.cmd")


def build_wsl_bundle(wheel: Path, out: Path) -> Path:
    """The Linux runtime ``prismor wsl-sync`` streams into each WSL2 distro
    (``tar -xzf -`` under /opt/prismor/runtime/<version>): offline, so a
    distro needs no network, curl or Python of its own."""
    import tarfile
    stage = out.parent / "wsl-runtime.tmp"
    shutil.rmtree(stage, ignore_errors=True)
    # Bytecode: the host can't run the Linux interpreter unless it is Linux,
    # and the runtime precompiles with whatever matching Python it finds.
    subprocess.run([sys.executable, str(HERE.parent / "build_runtime.py"), "--target", "linux-x86_64",
                    "--wheel", str(wheel), "--out", str(stage)], check=True)
    launcher = stage / "bin" / "prismor"
    launcher.write_text(LINUX_LAUNCHER, encoding="ascii", newline="\n")
    out.mkdir(parents=True, exist_ok=True)
    bundle = out / "prismor-linux-x86_64.tar.gz"

    def _mode(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        # A Windows build host has no exec bits: mark the interpreter and launcher.
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        if ti.isfile() and (ti.name.startswith("bin/") or ti.name.endswith(".so") or ".so." in ti.name):
            ti.mode = 0o755
        elif ti.isdir():
            ti.mode = 0o755
        elif ti.isfile():
            ti.mode = 0o644
        return ti

    with tarfile.open(bundle, "w:gz") as tar:
        for child in sorted(stage.iterdir()):
            tar.add(child, arcname=child.name, filter=_mode)
    shutil.rmtree(stage, ignore_errors=True)
    return bundle


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("wheel", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--compile-with")
    ap.add_argument("--no-wsl", action="store_true",
                    help="leave out the Linux runtime the package installs into WSL2 distros")
    a = ap.parse_args()
    ver = a.wheel.name.split("-")[1]
    pkg = a.out / f"prismor-{ver}-windows"
    shutil.rmtree(pkg, ignore_errors=True)
    pkg.mkdir(parents=True)
    cmd = [sys.executable, str(HERE.parent / "build_runtime.py"), "--target", "windows-x64",
           "--wheel", str(a.wheel), "--out", str(pkg / "runtime")]
    if a.compile_with:
        cmd += ["--compile-with", a.compile_with]
    subprocess.run(cmd, check=True)
    if not a.no_wsl:
        build_wsl_bundle(a.wheel, pkg / "wsl")
    for name in SCRIPTS:
        text = (HERE / name).read_text(encoding="utf-8").replace("__VERSION__", ver)
        # PowerShell 5.1 reads BOM-less files as ANSI; the scripts are ASCII.
        text.encode("ascii")
        (pkg / name).write_bytes(text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"))
    (pkg / "VERSION").write_text(ver, encoding="ascii")
    archive = shutil.make_archive(str(pkg), "zip", root_dir=pkg)
    print(f"built {pkg} and {archive}")


if __name__ == "__main__":
    main()
