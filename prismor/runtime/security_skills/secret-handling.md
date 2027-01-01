---
name: secret-handling
description: Handle API keys, tokens, passwords and other secrets safely. Use when a task needs a credential, before reading or editing a .env or config file, when a command's output may contain a secret, and before committing.
---

# Secret handling

A secret that enters your context can end up in a log, a transcript, a commit
or a model provider. Keep real values out of it.

- Never print, echo, cat or log a secret's value. To check that a variable is
  set, test that it is not empty (`test -n "$API_KEY"`) instead of printing it.
- When Prismor Cloak is set up, refer to a secret as `@@SECRET:<name>@@` in
  commands and code. Prismor puts the real value in when the command runs and
  removes it from the output. `prismor cloak list` shows the names you can use.
- Do not read `.env` files, private keys or cloud credential files unless the
  task needs it. When it does, tell the user first.
- Never write a real secret into source code, tests, docs or a commit. Use an
  environment variable or the placeholder.
- Before committing, read `git diff --staged` for keys, tokens and `.env`
  files, and check that `.env` is listed in `.gitignore`.
- Never send a secret to a URL, issue, chat or service the user did not name.
- If a secret was exposed anyway, say so plainly, say where, and tell the user
  to rotate it. Do not rewrite git history on your own to hide it.
