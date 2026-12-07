"""Is the Antigravity CLI that launched this hook able to ask anyone?

Its payload carries no permission mode, and under ``agy -p
--dangerously-skip-permissions`` a ``force_ask`` reply runs the call (agy
1.5.23). The command line of an ancestor process is the only sign.

A warm-server (hookd) fork has no agy ancestor, so the client sends its own
parent as ``PRISMOR_HOOK_PPID`` and the walk starts there.

ponytail: POSIX ``ps`` only; elsewhere this answers False, which keeps ``force_ask``.
"""
import os
import subprocess


def unattended(pid: int = 0) -> bool:
    if os.name != "posix":
        return False
    try:
        pid = pid or int(os.environ.get("PRISMOR_HOOK_PPID") or 0) or os.getppid()
    except ValueError:
        pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            break
        try:
            fields = subprocess.run(["ps", "-ww", "-o", "ppid=,args=", "-p", str(pid)],
                                    capture_output=True, text=True, timeout=2).stdout.split()
            pid, argv = int(fields[0]), fields[1:]
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            break
        if argv and os.path.basename(argv[0]) == "agy":
            flags = {arg.split("=", 1)[0] for arg in argv[1:]}
            return "--dangerously-skip-permissions" in flags and bool(flags & {"-p", "--print", "--prompt"})
    return False
