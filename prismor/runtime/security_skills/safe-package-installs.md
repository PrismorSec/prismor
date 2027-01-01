---
name: safe-package-installs
description: Check a package before installing or adding it. Use before any npm, pnpm, yarn, pip, uv, cargo or go install, before adding a dependency to a manifest, and before running a script downloaded from the internet.
---

# Safe package installs

Most supply-chain attacks arrive through an install that looked routine: a
misspelled name, a package published last week, an install script.

Before you install:

1. Check the name letter by letter against the one the user or the docs gave.
   Look-alike names are a common trick.
2. Prefer a dependency the project already has over adding a new one.
3. Install through Prismor: `prismor supplychain npm install <pkg>` (the same
   for pip, pnpm, yarn, uv, cargo and go). It checks the version against known
   vulnerabilities and the malicious-package feed. If it refuses, use the
   version it suggests or tell the user. Do not install around it.
4. Pin an exact version. Do not add version ranges, git URLs or tarball URLs
   unless the user asked for them.
5. Never pipe a downloaded script into a shell (`curl ... | sh`). Download it,
   tell the user what it does, and ask first.
6. To check what is already installed, run `prismor deps`.

When Prismor is not installed, still follow steps 1, 2, 4 and 5, and tell the
user which packages you added and why.
