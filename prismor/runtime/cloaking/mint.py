"""Minted credentials: a short-lived credential per command or MCP request.

``prismor cloak add NAME --from-ref REF`` with one of these references stores
no value, only how to mint one:

  aws-sts://<region>/<role_arn>[?duration=900&policy_arn=<arn>,<arn>]
      AWS STS AssumeRole with the caller's AWS credentials. Needs boto3.
      Placeholders: NAME_access_key_id, NAME_secret_access_key, NAME_session_token.
      ``policy_arn`` narrows the role further. AWS cannot revoke a session, so
      it lives until it expires (900 seconds is the AWS minimum).
  github-app://<app_id>/<installation_id>?key=<secret>&permissions=contents:read[&repos=a,b][&api=https://ghe/api/v3]
      A GitHub App installation token, limited to those permissions and repos.
      ``key`` names the vaulted private key (PEM); no agent may use that one.
  vault-lease://<mount>/<path>   (openbao-lease://… for OpenBao)
      A dynamic secret (database, AWS, RabbitMQ… engines). Same address and
      token variables as vault://. Placeholders: NAME_<field>.

Life of one credential. It is minted where the placeholder is resolved, after
policy, approval, the secret's agent list and its host binding have all passed:
in the child process for a shell command, in the gateway for an MCP request.
The value gets a vault entry of its own, ``minted_<name>_<id>``, so every
scrubber and read guard masks it like any other secret, and a token an agent
stashed in one call is still masked in the next. No agent may resolve that
entry: a placeholder always mints anew. When the command or request ends the
credential is revoked at the provider where that is possible, and the entry is
dropped once the credential is dead.

Under the vault's ``.meta`` (covered by the vault access guard):
    mint/<placeholder>   {"group", "field", "ref", "addr"}   the recipe
    issued/<id>.json     {"files", "expires", "revoke"}      what is out there
    mint-run             interpreter and path of this file, for decloak-exec.sh

    python3 -I mint.py issue <secrets_dir> <placeholder>...
        prints "id <id>" and "<placeholder> <vault entry>" lines, never a value
    python3 -I mint.py revoke <secrets_dir> <id>...
"""
from __future__ import annotations

import json
import os
import re
import secrets as _random
import signal
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple
from urllib.parse import parse_qs, quote

if __name__ == "__main__":  # decloak-exec.sh runs this file by path, with -I
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from prismor.runtime.cloaking import secrets_store as _store
from prismor.runtime.cloaking.sources import SourceError, _post_json, _safe_base, _vault_conn

SCHEMES = ("aws-sts://", "github-app://", "vault-lease://", "openbao-lease://")

#: A revoked or expired value stays maskable this long: the output scrubber
#: and the post-call hooks read the vault after the command has ended.
_GRACE = 300
_REVOKE_TIMEOUT = 5.0
_ENTRY = re.compile(r"minted_[A-Za-z0-9_-]{1,28}_[0-9a-f]{8}(_[A-Za-z0-9_]{1,17})?")


class Minted(NamedTuple):
    fields: Dict[str, str]             # {"": value} for a single-value credential
    expires: float
    revoke: Optional[Dict[str, str]]   # what _revoke needs besides the value, or None


def is_mint_ref(ref: str) -> bool:
    return ref.strip().startswith(SCHEMES)


def is_entry(name: str) -> bool:
    """Whether a vault entry is an issued credential rather than a registered secret."""
    return bool(_ENTRY.fullmatch(name))


# ── files ───────────────────────────────────────────────────────────────────

def _meta(sub: str) -> Path:
    return _store.secrets_dir() / ".meta" / sub


def _write(path: Path, text: str) -> None:
    for d in (path.parent.parent, path.parent):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{_random.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.replace(tmp, path)


def recipe(name: str) -> Optional[Dict[str, str]]:
    """How to mint placeholder ``name``, or None when it is not a minted one.
    A recipe that exists but cannot be read raises: never run without it."""
    path = _meta("mint") / _store._validate_name(name)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {k: str(data[k]) for k in ("group", "field", "ref", "addr")}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SourceError(f"the mint recipe for {name} is unreadable; add it again") from exc


def recipes() -> Dict[str, Dict[str, str]]:
    try:
        names = sorted(p.name for p in _meta("mint").iterdir() if not p.name.startswith("."))
    except OSError:
        return {}
    out = {}
    for n in names:
        try:
            out[n] = recipe(n) or {}
        except SourceError:
            out[n] = {"group": n, "field": "", "ref": "(unreadable)", "addr": ""}
    return out


# ── providers ───────────────────────────────────────────────────────────────

def _query(ref: str, allowed: Tuple[str, ...]) -> Tuple[str, Dict[str, str]]:
    """(body, params). An unknown parameter is an error: a misspelled scope
    must not silently mint a wider credential."""
    body, _, raw = ref.split("://", 1)[1].partition("?")
    params = {k: ",".join(v) for k, v in parse_qs(raw, keep_blank_values=True).items()}
    for k, v in params.items():
        if k not in allowed or not v:
            raise SourceError(f"{'empty' if k in allowed else 'unknown'} parameter {k!r} in the reference "
                              f"(known: {', '.join(allowed) or 'none'})")
    return body.strip("/"), params


def _csv(value: str) -> List[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _mint_aws(ref: str, group: str, addr: str) -> Minted:
    body, q = _query(ref, ("duration", "policy_arn"))
    region, _, arn = body.partition("/")
    if not region or not re.fullmatch(r"arn:[a-z-]+:iam::\d{12}:role/.+", arn):
        raise SourceError("aws-sts reference must be aws-sts://<region>/<role_arn>[?duration=900&policy_arn=...]")
    if not q.get("duration", "900").isdigit():
        raise SourceError("duration must be a number of seconds")
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        raise SourceError("aws-sts references need boto3 (pip install boto3)")
    args: Dict[str, Any] = {"RoleArn": arn, "RoleSessionName": f"prismor-{group}"[:64],
                            "DurationSeconds": int(q.get("duration", "900"))}
    if q.get("policy_arn"):
        args["PolicyArns"] = [{"arn": a} for a in _csv(q["policy_arn"])]
    try:
        c = boto3.client("sts", region_name=region, config=Config(
            connect_timeout=5, read_timeout=20, retries={"max_attempts": 2})).assume_role(**args)["Credentials"]
    except ClientError as exc:
        err = exc.response.get("Error", {})
        raise SourceError(f"AWS STS {err.get('Code', 'error')}: {err.get('Message', '')[:200]}".rstrip())
    except BotoCoreError as exc:
        raise SourceError(f"AWS credentials: {exc}")
    return Minted({"access_key_id": c["AccessKeyId"], "secret_access_key": c["SecretAccessKey"],
                   "session_token": c["SessionToken"]}, c["Expiration"].timestamp(), None)


def _github_ref(ref: str) -> Tuple[str, str, Dict[str, str]]:
    body, q = _query(ref, ("key", "permissions", "repos", "api"))
    app, _, inst = body.partition("/")
    if not app or not inst.isdigit() or not q.get("key") or not q.get("permissions"):
        raise SourceError("github-app reference must be github-app://<app_id>/<installation_id>"
                          "?key=<secret name>&permissions=contents:read[&repos=a,b]")
    return app, inst, q


def _mint_github(ref: str, group: str, addr: str) -> Minted:
    import base64

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    app, inst, q = _github_ref(ref)
    perms = dict(p.partition(":")[::2] for p in _csv(q["permissions"]))
    if not all(v in ("read", "write", "admin") for v in perms.values()):
        raise SourceError("permissions must look like contents:read,issues:write")
    base = _safe_base(q.get("api") or "https://api.github.com", "api=")
    try:
        pem = (_store.secrets_dir() / _store._validate_name(q["key"])).read_bytes()
        key = serialization.load_pem_private_key(pem, password=None)
    except (OSError, ValueError, TypeError):
        raise SourceError(f"key={q['key']} is not a vaulted PEM private key (add it with "
                          f"`prismor cloak add {q['key']} --from-file <app>.pem`)") from None

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    now = int(time.time())
    signed = ".".join(b64(json.dumps(p, separators=(",", ":")).encode()) for p in (
        {"alg": "RS256", "typ": "JWT"}, {"iat": now - 60, "exp": now + 300, "iss": app}))
    jwt = signed + "." + b64(key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))
    body: Dict[str, object] = {"permissions": perms}
    if q.get("repos"):
        body["repositories"] = _csv(q["repos"])
    out = _post_json(f"{base}/app/installations/{inst}/access_tokens", body, jwt)
    token = out.get("token")
    if not isinstance(token, str) or not token:
        raise SourceError("GitHub returned no installation token")
    try:
        expires = datetime.fromisoformat(str(out.get("expires_at")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        expires = now + 3600.0  # GitHub's fixed lifetime
    return Minted({"": token}, expires, {"kind": "github", "base": base})


def _mint_vault(ref: str, group: str, addr: str) -> Minted:
    body, _ = _query(ref, ())
    parts = [p for p in body.split("/") if p]
    if len(parts) < 2:
        raise SourceError("vault-lease reference must be vault-lease://<mount>/<path>, e.g. vault-lease://database/creds/readonly")
    base, headers = _vault_conn(ref.startswith("openbao"), addr)
    out = _post_json(f"{base}/v1/{'/'.join(quote(p, safe='') for p in parts)}", None, headers=headers)
    data, lease, ttl = out.get("data"), out.get("lease_id"), out.get("lease_duration")
    if not isinstance(data, dict) or not lease or not isinstance(ttl, int) or ttl <= 0:
        raise SourceError("that path returned no lease, so it is not a dynamic secret; use vault:// for a stored one")
    fields = {re.sub(r"[^A-Za-z0-9_]", "_", k): v for k, v in data.items() if isinstance(v, str) and v}
    if not fields:
        raise SourceError("the lease has no text fields")
    return Minted(fields, time.time() + ttl, {"kind": "vault", "base": base, "lease": str(lease),
                                              "bao": "1" if ref.startswith("openbao") else ""})


def _mint(r: Dict[str, str]) -> Minted:
    fn = {"aws-sts": _mint_aws, "github-app": _mint_github}.get(r["ref"].split("://")[0], _mint_vault)
    return fn(r["ref"], r["group"], r["addr"])


def _revoke(how: Dict[str, str], value: str) -> None:
    if how["kind"] == "github":
        _post_json(f"{how['base']}/installation/token", None, value, method="DELETE", timeout=_REVOKE_TIMEOUT)
    else:
        _, headers = _vault_conn(bool(how["bao"]), how["base"])
        _post_json(f"{how['base']}/v1/sys/leases/revoke", {"lease_id": how["lease"]}, headers=headers,
                   timeout=_REVOKE_TIMEOUT)


# ── register ────────────────────────────────────────────────────────────────

def add(name: str, ref: str) -> List[str]:
    """Register ``name`` as minted from ``ref``; returns its placeholder names.
    Mints once (and revokes) to prove the reference works and learn its fields."""
    _store._validate_name(name)
    ref = ref.strip()
    addr = _vault_conn(ref.startswith("openbao"))[0] if "-lease://" in ref else ""
    # Kept with the recipe: an agent that sets VAULT_ADDR for a command must
    # not be able to send the Vault token to a server of its choosing.
    r = {"group": name, "field": "", "ref": ref, "addr": addr}
    got = _mint(r)
    names = {(f"{name}_{f}" if f else name): f for f in got.fields}
    try:
        for n in names:
            _store._validate_name(n)
            other = recipe(n)
            if (_store.secrets_dir() / n).exists() or (other and other["group"] != name):
                raise SourceError(f"a secret named {n} already exists; remove it first or pick another name")
    finally:
        if got.revoke:
            try:
                _revoke(got.revoke, next(iter(got.fields.values())))
            except SourceError as exc:
                sys.stderr.write(f"warning: the test credential was not revoked ({exc}); it expires by itself\n")
    for n, old in recipes().items():
        if old["group"] == name and n not in names:
            (_meta("mint") / n).unlink(missing_ok=True)
    _write(_store.secrets_dir() / ".meta" / "mint-run",
           f"{os.path.abspath(sys.executable)}\n{Path(__file__).resolve()}\n")
    for n, f in names.items():
        _write(_meta("mint") / n, json.dumps({**r, "field": f}))
    if ref.startswith("github-app://"):
        # The app's private key can mint any token: only this module reads it.
        _store.set_agents(_github_ref(ref)[2]["key"], [])
    return list(names)


def remove(name: str) -> List[str]:
    """Forget the recipe ``name`` belongs to (by its own or any placeholder name)."""
    all_ = recipes()
    group = all_[name]["group"] if name in all_ else name
    gone = [n for n, r in all_.items() if r["group"] == group]
    for n in gone:
        _store.set_agents(n, None)
        (_meta("mint") / n).unlink(missing_ok=True)
    return gone


# ── per call ────────────────────────────────────────────────────────────────

def _prune(now: float) -> None:
    for rec in _meta("issued").glob("*.json"):
        try:
            data = json.loads(rec.read_text(encoding="utf-8"))
            if float(data["expires"]) + _GRACE > now:
                continue
            for f in data["files"]:
                if is_entry(f):
                    _store.remove_secret(f)
            rec.unlink(missing_ok=True)
        except (OSError, ValueError, KeyError, TypeError):
            continue


def issue(names: List[str]) -> Tuple[List[str], Dict[str, str]]:
    """Mint for the recipes among ``names``, once per credential so its fields
    belong together. Returns (issue ids, {placeholder: vault entry}); on any
    failure revokes what it already minted and raises."""
    wanted = {n: r for n in dict.fromkeys(names) for r in [recipe(n)] if r}
    ids: List[str] = []
    out: Dict[str, str] = {}
    _prune(time.time())
    try:
        for group in dict.fromkeys(r["group"] for r in wanted.values()):
            got = _mint(next(r for r in wanted.values() if r["group"] == group))
            iid = _random.token_hex(4)
            files = {f: f"minted_{group[:28]}_{iid}" + (f"_{f[:17]}" if f else "") for f in got.fields}
            if len(set(files.values())) != len(files):  # two long field names cut to the same one
                files = {f: f"minted_{group[:28]}_{iid}_{i}" for i, f in enumerate(files)}
            ids.append(iid)
            # The record first: a crash past this point leaves something to prune.
            _write(_meta("issued") / f"{iid}.json", json.dumps(
                {"group": group, "files": list(files.values()), "expires": got.expires, "revoke": got.revoke}))
            for f, entry in files.items():
                _store.set_agents(entry, [])  # before the value: no placeholder may name it
                _store.add_secret(entry, got.fields[f])
            for n, r in wanted.items():
                if r["group"] == group:
                    if r["field"] not in files:
                        raise SourceError(f"the credential for {n} no longer has the field {r['field']!r}; add it again")
                    out[n] = files[r["field"]]
            _ledger("used", group)
    except Exception as exc:
        revoke(ids)
        _ledger("blocked", ", ".join(wanted))
        if isinstance(exc, SourceError):
            raise
        raise SourceError(f"could not mint: {type(exc).__name__}") from exc  # never the message: it may hold a value
    return ids, out


def revoke(ids: List[str]) -> None:
    """End these credentials now where the provider can. Never raises: one that
    cannot be revoked stays masked until it expires."""
    for iid in ids:
        rec = _meta("issued") / f"{iid}.json"
        try:
            data = json.loads(rec.read_text(encoding="utf-8"))
            if not data.get("revoke"):
                continue
            entry = _store.secrets_dir() / data["files"][0]
            _revoke(data["revoke"], entry.read_text(encoding="utf-8"))
            _write(rec, json.dumps({**data, "expires": min(data["expires"], time.time()), "revoke": None}))
        except (SourceError, OSError, ValueError, KeyError, IndexError) as exc:
            try:
                sys.stderr.write(f"[prismor] minted credential not revoked, it expires by itself: "
                                 f"{exc if isinstance(exc, SourceError) else type(exc).__name__}\n")
            except OSError:  # nobody reads it any more; the next one still has to be revoked
                pass


@contextmanager
def _unbroken() -> Iterator[None]:
    """Hold signals back until the block is done: a credential the provider
    made but nobody recorded could not be revoked."""
    if not hasattr(signal, "pthread_sigmask"):  # Windows
        yield
        return
    old = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGINT, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


@contextmanager
def minted(names: List[str]) -> Iterator[Dict[str, str]]:
    """``{placeholder: value}`` for the minted names among ``names``, revoked on exit."""
    ids: List[str] = []
    try:
        with _unbroken():
            ids, entries = issue(names)
        yield {n: (_store.secrets_dir() / e).read_text(encoding="utf-8") for n, e in entries.items()}
    finally:
        with _unbroken():
            revoke(ids)


def stand_ins() -> Dict[str, str]:
    """A harmless value per minted placeholder, to screen the resolved form of
    a command before anything is minted for it."""
    return {n: "prismor-minted-credential" for n in recipes()}


def _ledger(action: str, name: str) -> None:
    from prismor.runtime.cloaking import ledger
    ledger.record("mint", action, name)


# ── MCP gateway headers ─────────────────────────────────────────────────────

@contextmanager
def resolved_headers(headers: Dict[str, str], host: str) -> Iterator[Tuple[Dict[str, str], Dict[str, str]]]:
    """(headers with placeholders filled in, {name: value} to scrub from the reply).

    The same gates as a shell command: the secret's agent list and its host
    binding. Anything unresolved raises SourceError; a literal placeholder is
    never sent."""
    from prismor.runtime.agent_env import caller_agents
    from prismor.runtime.cloaking import bindings
    from prismor.runtime.cloaking.runtime import _read_secret_map, decloak_text, placeholder_names

    names = [n for v in headers.values() for n in placeholder_names(str(v))]
    if not names:
        yield headers, {}
        return
    try:
        bound = bindings.load(_store.secrets_dir())
    except (OSError, ValueError) as exc:
        raise SourceError("secret bindings are unreadable") from exc
    for n in names:
        if not _store.agent_allowed(n, caller_agents()):
            raise SourceError(f"secret {n} is not shared with this agent")
        if n in bound and not bindings.host_allowed(host, bound[n]):
            raise SourceError(f"secret {n} may only be sent to {', '.join(bound[n])}, not {host}")
    with minted(names) as fresh:
        stored = _read_secret_map()
        values = {n: fresh[n] if n in fresh else stored.get(n, "").rstrip("\n") for n in names}
        missing = [n for n, v in values.items() if not v]
        if missing:
            raise SourceError(f"secret {missing[0]} is not registered (prismor cloak add {missing[0]})")
        yield {k: decloak_text(str(v), secrets=values) for k, v in headers.items()}, values


def main(argv: List[str]) -> int:
    action, sdir, rest = argv[0], argv[1], argv[2:]
    os.environ["PRISMOR_SECRETS_DIR"] = sdir
    if action == "revoke":
        revoke(rest)
        return 0
    try:
        ids, entries = issue(rest)
    except SourceError as exc:
        sys.stderr.write(f"prismor cloak refused: no credential could be minted: {exc}\n")
        return 3
    sys.stdout.write("".join([f"id {i}\n" for i in ids] + [f"{n} {e}\n" for n, e in entries.items()]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
