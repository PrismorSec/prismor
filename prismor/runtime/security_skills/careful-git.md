---
name: careful-git
description: Use git without losing work or leaking secrets. Use before committing, pushing, force pushing, rebasing, resetting, deleting a branch, or changing git config and hooks.
---

# Careful git

- Never force push to main, master or any shared branch. On your own branch,
  use `git push --force-with-lease`, and only after telling the user.
- Do not rewrite history that was already pushed (rebase, amend,
  filter-repo) unless the user asked for it.
- Before `git reset --hard`, `git checkout -- .`, `git clean -fd` or deleting a
  branch, run `git status` and tell the user what would be lost.
- Never skip hooks with `--no-verify`. If a hook fails, fix the cause or ask.
- Before each commit, read `git diff --staged`. Leave out secrets, `.env`
  files, large binaries and files that have nothing to do with the task.
- Do not change `git config`, credential helpers or files in `.git/hooks`
  unless the user asked for it.
- Commit and push only when the user asked you to.
