---
name: destructive-commands
description: Avoid destroying data or weakening the machine. Use before deleting files, running rm -rf, dropping or truncating a database, changing permissions, using sudo, killing processes, or running any command that cannot be undone.
---

# Destructive commands

- Before deleting, list what would go (`ls`, `find ... -print`) and check that
  the path is the one you mean. Never run `rm -rf` on a path built from a
  variable that might be empty, on `~` or `/`, or on a parent of the project.
- Prefer a step that can be undone: move files to a backup folder or rename
  them instead of deleting them.
- Never drop, truncate or bulk-delete production data. Before a destructive
  query on any database, say which database you are connected to and ask.
- Do not use `sudo`, `chmod 777` or `chown -R` on system paths, and do not turn
  off a firewall, antivirus or security tool, unless the user asked for that
  exact thing.
- Stop only the processes you started.
- When unsure whether a command is risky, run `prismor check "<command>"`. It
  says whether Prismor would block it and why.
- If Prismor blocks a command, do not reword it to get past the block. Tell the
  user what was blocked and the steps it printed.
