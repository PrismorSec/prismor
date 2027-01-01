"""``prismor proxy -- <agent> [args...]``: the LLM lane without a base URL.

Pointing an agent at the proxy with ``ANTHROPIC_BASE_URL`` works, but Claude
Code treats a custom base URL as "not first-party" and turns features off
(``/remote-control``, claude.ai connectors). Some agents have no base-URL knob
at all. Warp runs the agent as a child behind a CONNECT proxy instead:

- The child gets ``HTTPS_PROXY`` pointing at a loopback port and a local CA in
  its own environment only. Nothing is added to the system keychain.
- Only model API hosts are decrypted: the built-in list, the Bedrock, Vertex or
  Foundry host the launching environment names, and ``warp_hosts`` in
  proxy.json. Every other host is tunnelled as raw bytes; the address is logged
  and checked against policy, the contents are not read.
- On a decrypted host, model traffic (``/v1/messages``, ``/v1/responses``,
  ``:generateContent``, token counting, embeddings, batches…) goes to the
  Prismor proxy. OAuth, telemetry and control-plane WebSockets go to the real
  host. A WebSocket that carries model traffic cannot be screened: enforce
  refuses it, observe logs it.
- An HTTPS_PROXY already set when warp starts is used for every connection out.

The agent still believes it talks to api.anthropic.com, so its first-party
checks pass, and every proposed tool call is screened by the same proxy.

Certificates are made with the ``openssl`` CLI: the stdlib cannot build an
X.509 certificate and the package keeps one runtime dependency.
"""
from __future__ import annotations

import io
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
from http.client import HTTPConnection, HTTPException, HTTPResponse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set
from urllib.parse import urlsplit

from prismor.runtime.proxy import (
    DEFAULT_UPSTREAMS,
    MAX_BODY_BYTES,
    _ThreadingHTTPServer,
    build_proxy_server,
    egress_proxy,
    generation_route,
    https_connection,
    is_passthrough,
    is_unscreened_model_path,
    shutdown_proxy,
)
from prismor.runtime.store import prismor_home

#: Providers that serve nothing but models, which agent frameworks call by name.
#: Each has model calls on paths of its own (Mistral's /v1/agents/completions,
#: DeepSeek's /beta/completions), so every POST to them goes to the proxy.
MODEL_HOSTS = frozenset({
    "api.groq.com", "api.mistral.ai", "api.deepseek.com", "api.x.ai", "api.together.xyz",
    "api.fireworks.ai", "api.cerebras.ai", "router.huggingface.co"})

#: Hosts agents call for model traffic. Only these are decrypted, and only
#: their generation paths are diverted; each diverted call goes back to the
#: host it was sent to. Seen live 2026-11-21: Codex with a ChatGPT login calls
#: chatgpt.com, agy calls daily-cloudcode-pa, OpenCode's default model calls
#: opencode.ai.
INTERCEPT_HOSTS = MODEL_HOSTS | frozenset(
    {urlsplit(u["base_url"]).hostname for u in DEFAULT_UPSTREAMS.values()
     if u["base_url"].startswith("https://")}
    | {"chatgpt.com", "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com",
       "opencode.ai", "openrouter.ai", "cli-chat-proxy.grok.com"})


def env_model_hosts(env: Mapping[str, str]) -> Set[str]:
    """The cloud model hosts Claude Code will call, from the variables that tell it to."""
    def on(name: str) -> bool:
        return (env.get(name) or "").strip().lower() in ("1", "true", "yes", "on")

    hosts: Set[str] = set()
    for name in ("ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "ANTHROPIC_FOUNDRY_BASE_URL"):
        url = urlsplit(env.get(name) or "")
        if url.scheme == "https" and url.hostname:
            hosts.add(url.hostname)
    if on("CLAUDE_CODE_USE_BEDROCK"):
        for name in ("AWS_REGION", "AWS_DEFAULT_REGION", "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION"):
            if env.get(name):
                hosts.add(f"bedrock-runtime.{env[name].strip().lower()}.amazonaws.com")
    if on("CLAUDE_CODE_USE_VERTEX"):
        for name, value in env.items():
            if value and (name == "CLOUD_ML_REGION" or name.startswith("VERTEX_REGION_")):
                region = value.strip().lower()
                hosts.add("aiplatform.googleapis.com" if region == "global"
                          else f"aiplatform.{region}.rep.googleapis.com" if region in ("us", "eu")
                          else f"{region}-aiplatform.googleapis.com")
    if on("CLAUDE_CODE_USE_FOUNDRY") and env.get("ANTHROPIC_FOUNDRY_RESOURCE"):
        hosts.add(f"{env['ANTHROPIC_FOUNDRY_RESOURCE'].strip().lower()}.services.ai.azure.com")
    if not hosts and any(on(f"CLAUDE_CODE_USE_{c}") for c in ("BEDROCK", "VERTEX", "FOUNDRY")):
        sys.stderr.write("[prismor] warp: Claude Code is set to use a cloud provider but its region or "
                         "resource is not in the environment, so that traffic will NOT be screened. "
                         "Add the host to `warp_hosts` in proxy.json.\n")
    # These become certificate names and an openssl config line.
    return {h for h in hosts if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", h)}

# RFC 9110 7.6.1: meaningful on one connection only, never copied across.
_HOP = frozenset({"connection", "proxy-connection", "keep-alive", "proxy-authenticate",
                  "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"})

# Where the OS keeps its public roots, for the env vars that REPLACE a trust store.
_SYSTEM_ROOTS = ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt",
                 "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem")

_CA_CNF = """[req]
distinguished_name = dn
[dn]
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
"""


def _openssl(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], cwd=str(cwd), capture_output=True, text=True)


def _system_roots(env: Mapping[str, str], own_dir: Path) -> Optional[Path]:
    """The trust store the child would have had without us.

    A SSL_CERT_FILE that is already our bundle (warp inside warp) is skipped,
    or the bundle would nest on every launch.
    """
    candidates = [env.get("SSL_CERT_FILE") or "", ssl.get_default_verify_paths().cafile or ""]
    for c in candidates + list(_SYSTEM_ROOTS):
        if c and Path(c).is_file() and Path(c).parent != own_dir:
            return Path(c)
    return None


class LocalCA:
    """A P-256 root under $PRISMOR_HOME/warp, trusted only by warp children."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.cert = root / "ca.pem"
        self.key = root / "ca.key"

    @classmethod
    def load_or_create(cls, root: Path) -> "LocalCA":
        ca = cls(root)
        root.mkdir(parents=True, exist_ok=True)
        os.chmod(root, 0o700)
        fresh = (ca.cert.exists() and ca.key.exists()
                 and _openssl(root, "x509", "-checkend", "86400", "-noout",
                              "-in", ca.cert.name).returncode == 0)
        if not fresh:
            # Derived state: an expired or broken root is replaced, not reported.
            (root / "ca.cnf").write_text(_CA_CNF, encoding="utf-8")
            for step in (("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key"),
                         ("req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "825",
                          "-subj", "/CN=Prismor warp local CA", "-config", "ca.cnf",
                          "-extensions", "v3_ca", "-out", "ca.pem")):
                out = _openssl(root, *step)
                if out.returncode != 0:
                    raise RuntimeError(f"openssl {step[0]} failed: {out.stderr.strip()}")
        os.chmod(ca.key, 0o600)
        return ca

    def server_context(self, hosts: Iterable[str]) -> ssl.SSLContext:
        """One leaf with every intercepted host as a SAN, minted per launch.

        ponytail: one leaf for the fixed host list, no SNI callback; add
        per-host minting if routes ever take arbitrary hosts.
        """
        r = self.root
        san = ",".join(f"DNS:{h}" for h in sorted(hosts))
        (r / "leaf.cnf").write_text(
            "[leaf]\nbasicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n"
            f"subjectAltName = {san}\nauthorityKeyIdentifier = keyid\n", encoding="utf-8")
        for step in (("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "leaf.key"),
                     ("req", "-new", "-key", "leaf.key", "-subj", "/CN=prismor-warp",
                      "-config", "ca.cnf", "-out", "leaf.csr"),
                     ("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                      "-set_serial", "0x" + secrets.token_hex(8), "-days", "397", "-sha256",
                      "-extfile", "leaf.cnf", "-extensions", "leaf", "-out", "leaf.pem")):
            out = _openssl(r, *step)
            if out.returncode != 0:
                raise RuntimeError(f"openssl {step[0]} failed: {out.stderr.strip()}")
        os.chmod(r / "leaf.key", 0o600)
        chain = r / "leaf-chain.pem"
        chain.write_text((r / "leaf.pem").read_text(encoding="utf-8")
                         + self.cert.read_text(encoding="utf-8"), encoding="utf-8")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(chain), str(r / "leaf.key"))
        # http/1.1 only: an h2 stream would not parse as BaseHTTPRequestHandler input.
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    def write_trust_files(self, env: Mapping[str, str]) -> Dict[str, str]:
        """Trust files for the child. Returns env vars to set.

        NODE_EXTRA_CA_CERTS appends to Node's roots, so it gets our CA plus any
        extra file the user already had. SSL_CERT_FILE, CURL_CA_BUNDLE and
        REQUESTS_CA_BUNDLE REPLACE the trust store, so they get our CA plus the
        system roots; a CA-only file there breaks every other HTTPS client the
        agent runs (pip, gcloud).
        """
        ca = self.cert.read_text(encoding="utf-8")
        extra = self.root / "node-extra.pem"
        prior = env.get("NODE_EXTRA_CA_CERTS") or ""
        prior_text = Path(prior).read_text(encoding="utf-8") if prior and Path(prior).is_file() \
            and Path(prior) != extra else ""
        extra.write_text(ca + prior_text, encoding="utf-8")
        bundle = self.root / "ca-bundle.pem"
        roots = _system_roots(env, self.root)
        bundle.write_text(ca + (roots.read_text(encoding="utf-8") if roots else ""), encoding="utf-8")
        if roots is None:
            sys.stderr.write("[prismor] warp: no system root bundle found; non-provider HTTPS "
                             "in the agent may fail. Set SSL_CERT_FILE before launching.\n")
        # Goose asks the macOS keychain and reads none of the others; its own setting
        # adds to that, like Node's. One the user set is for their gateway: theirs wins.
        out = {"NODE_EXTRA_CA_CERTS": str(extra),
               "GOOSE_CA_CERT_PATH": env.get("GOOSE_CA_CERT_PATH") or str(self.cert)}
        out.update({k: str(bundle) for k in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE")})
        return out


def _covers(entry: str, hosts: Iterable[str]) -> bool:
    """Whether a NO_PROXY entry would send one of ``hosts`` around the tunnel."""
    e = entry.strip().lower()
    if e == "*":
        return True
    if e.count(":") == 1:
        e = e.split(":")[0]
    e = e.lstrip("*").lstrip(".")
    return bool(e) and any(h == e or h.endswith("." + e) for h in hosts)


def child_env(base: Mapping[str, str], proxy_url: str, trust: Mapping[str, str],
              hosts: Iterable[str] = INTERCEPT_HOSTS) -> Dict[str, str]:
    env = dict(base)
    # The agent must believe it talks to the real host; a leftover base URL from
    # an earlier `prismor proxy` session would defeat that.
    env.pop("ANTHROPIC_BASE_URL", None)
    env.pop("ANTHROPIC_UNIX_SOCKET", None)
    env["HTTPS_PROXY"] = env["https_proxy"] = proxy_url
    # Node's own fetch, which the OpenAI, Anthropic and Google SDKs use, ignores
    # HTTPS_PROXY without this (Node 22.21+ and 24+; older ones have no such switch).
    env["NODE_USE_ENV_PROXY"] = "1"
    given = [p for p in (env.get("NO_PROXY") or env.get("no_proxy") or "").split(",") if p]
    # The tunnel still honours the dropped entries when it dials out itself.
    no_proxy = [p for p in given if not _covers(p, hosts)]
    if len(no_proxy) != len(given):
        sys.stderr.write("[prismor] warp: NO_PROXY entries that cover a model host are ignored "
                         "for this agent\n")
    for local in ("localhost", "127.0.0.1", "::1"):
        if local not in no_proxy:
            no_proxy.append(local)
    env["NO_PROXY"] = env["no_proxy"] = ",".join(no_proxy)
    env.update(trust)
    return env


def _splice(a: socket.socket, b: socket.socket) -> None:
    """Copy bytes both ways until either side closes. Blocks."""
    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        for s in (dst, src):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join()


def _dial(host: str, port: int) -> socket.socket:
    """A TCP connection to ``host``, through the launcher's HTTPS_PROXY if it names one."""
    via = egress_proxy(host)
    if via is None:
        sock = socket.create_connection((host, port), timeout=30)
    else:
        conn = HTTPConnection(via[0], via[1], timeout=30)
        conn.set_tunnel(host, port, headers=via[2])
        # ponytail: http.client may buffer bytes the far end sends before we
        # speak (an SSH banner). TLS clients speak first, so HTTPS is unaffected.
        conn.connect()
        sock = conn.sock
    sock.settimeout(None)
    return sock


def _is_loopback(addr: str) -> bool:
    return addr == "::1" or addr.startswith("127.") or addr.startswith("::ffff:127.")


class _Replay(io.RawIOBase):
    """``head`` followed by the rest of ``sock``, for http.client to parse."""

    def __init__(self, head: bytes, sock) -> None:
        self._head, self._sock = head, sock

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:
        data = self._head[:len(buf)] or self._sock.recv(len(buf))
        self._head = self._head[len(data):]
        buf[:len(data)] = data
        return len(data)

    def makefile(self, *_args):
        return io.BufferedReader(self)


class _Decrypted(BaseHTTPRequestHandler):
    """One decrypted connection to an intercepted host."""

    protocol_version = "HTTP/1.1"
    divert_port = 0
    token = ""
    enforce = False
    judge: Optional[Callable[[str], Optional[str]]] = None

    def _diverts(self) -> bool:
        """Model traffic goes to the proxy. Besides generation that is token
        counting and embeddings (masked there), and batches and the like, which
        the proxy masks in observe and refuses in enforce. So is any path we do
        not know on a host that serves only models; a multipart form is a file
        upload there, never a prompt."""
        return bool(self.divert_port) and bool(
            generation_route(self.path)
            or (self.command == "POST" and (
                is_unscreened_model_path(self.path) or is_passthrough(self.path)
                or (self.upstream[0] in MODEL_HOSTS
                    and not (self.headers.get("Content-Type") or "").lower().startswith("multipart/")))))

    def __init__(self, request, client_address, server, upstream) -> None:
        self.upstream = upstream
        super().__init__(request, client_address, server)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    def _relay(self) -> None:
        host, port = self.upstream
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            try:
                body = self._read_chunked()  # agy sends its body this way
            except ValueError:
                self.close_connection = True
                self.send_error(413)
                return
        else:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
        # http.client sets Content-Length from the body we pass.
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in _HOP and k.lower() != "content-length"}
        if "upgrade" in (self.headers.get("Connection") or "").lower():
            if generation_route(self.path):
                # Codex opens a WebSocket to /v1/responses first. Spliced to the
                # real host it would skip the screen, so refuse it: the client
                # falls back to HTTPS, which is diverted like any other call.
                # 426, as the proxy answers: on a 403 Codex retries for 8 s first.
                self.send_error(426, "prismor warp: model traffic must use HTTPS to be screened")
                self.close_connection = True
                return
            if is_unscreened_model_path(self.path):
                # Realtime and Live sessions: no HTTPS fallback, nothing to screen.
                reason = ("prismor warp: live model sessions cannot be screened (fail-closed)"
                          if self.enforce else
                          self.judge and self.judge(f"wss://{host}{urlsplit(self.path).path}"))
                if reason:
                    self.send_error(403, _one_line(reason))
                    self.close_connection = True
                    return
            self._upgrade(host, port, body)
            return
        if self._diverts():
            self.server.screened = True
            conn = HTTPConnection("127.0.0.1", self.divert_port, timeout=600)
            headers = {k: v for k, v in headers.items() if k.lower() != "host"}
            headers["Host"] = f"127.0.0.1:{self.divert_port}"
            headers["X-Prismor-Warp"] = self.token
            headers["X-Prismor-Warp-Origin"] = host
        else:
            # ponytail: a fresh upstream connection per request; pool it if the
            # passthrough paths (telemetry, OAuth) ever show up in latency.
            conn = https_connection(host, port, 600, ssl.create_default_context())
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
        except OSError as exc:
            self.send_error(502, f"prismor warp: upstream error: {exc}")
            return
        try:
            self._answer(resp)
        finally:
            conn.close()

    def _read_chunked(self) -> bytes:
        parts = []
        while True:
            size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass  # trailers
                return b"".join(parts)
            parts.append(self.rfile.read(size))
            self.rfile.readline()  # CRLF after each chunk
            if sum(map(len, parts)) > MAX_BODY_BYTES:
                raise ValueError("chunked body over the proxy's size cap")

    def _answer(self, resp) -> None:
        no_body = self.command == "HEAD" or resp.status in (204, 304) or resp.status < 200
        length = resp.getheader("Content-Length")
        chunked = not no_body and length is None
        self.send_response_only(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in _HOP:
                self.send_header(k, v)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        if no_body:
            return
        try:
            # read1: whatever has arrived, so SSE reaches the agent token by token.
            while True:
                data = resp.read1(65536)
                if not data:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data) if chunked else data)
                self.wfile.flush()
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except OSError:
            self.close_connection = True

    def _upgrade(self, host: str, port: int, body: Optional[bytes]) -> None:
        """WebSocket and friends: raw TLS to the real host, never to the proxy.

        The control plane behind /remote-control is exactly what must stay
        first-party, and an HTTP client cannot produce a 101 anyway.
        """
        try:
            up = ssl.create_default_context().wrap_socket(_dial(host, port), server_hostname=host)
        except OSError as exc:
            self.send_error(502, f"prismor warp: upstream error: {exc}")
            return
        lines = [f"{self.command} {self.path} {self.request_version}"]
        lines += [f"{k}: {v}" for k, v in self.headers.items()]
        self.close_connection = True
        try:
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b""))
            head = b""
            while not head.endswith(b"\r\n\r\n") and len(head) < 65536:
                byte = up.recv(1)
                if not byte:
                    break
                head += byte
            # Splice only once the server has switched protocols. Before that the
            # connection is still HTTP, and the next request on it would reach
            # the provider without being screened.
            if head.split(b" ", 2)[1:2] == [b"101"]:
                self.connection.sendall(head)
                _splice(self.connection, up)
                return
            resp = HTTPResponse(_Replay(head, up), method=self.command)
            resp.begin()
            self._answer(resp)
        except (OSError, HTTPException) as exc:
            self.log_error("upgrade failed: %s", exc)
        finally:
            up.close()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _relay


def _one_line(text: str) -> str:
    """Fit for an HTTP reason phrase."""
    return " ".join(str(text).encode("ascii", "replace").decode().split())[:300]


class _Tunnel(BaseHTTPRequestHandler):
    """The CONNECT proxy the child's HTTPS_PROXY names."""

    protocol_version = "HTTP/1.1"
    hosts: frozenset = INTERCEPT_HOSTS
    tls: Optional[ssl.SSLContext] = None
    decrypted = _Decrypted
    judge: Optional[Callable[[str], Optional[str]]] = None

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    def do_CONNECT(self) -> None:  # noqa: N802
        self.close_connection = True
        if not _is_loopback(self.client_address[0]):
            self.send_error(403, "prismor warp: loopback only")  # never an open relay
            return
        host, _, port_s = self.path.rpartition(":")
        host = host.strip("[]").lower().rstrip(".")     # `api.openai.com.` is the same host
        try:
            port = int(port_s or 443)
        except ValueError:
            self.send_error(400)
            return
        # Before the decrypt branch: a model host that policy denies is denied too.
        where = f"[{host}]" if ":" in host else host
        reason = self.judge and self.judge(f"https://{where}" + ("/" if port == 443 else f":{port}/"))
        if reason:
            self.send_error(403, _one_line(reason))
            return
        if host not in self.hosts:
            try:
                up = _dial(host, port)
            except OSError:
                self.send_error(502)
                return
            self.send_response(200, "Connection established")
            self.end_headers()
            _splice(self.connection, up)
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        try:
            tls_sock = self.tls.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError):
            return
        self.decrypted(tls_sock, self.client_address, self.server, (host, port))


def start_tunnel(tls: ssl.SSLContext, divert_port: int,
                 hosts: Iterable[str] = INTERCEPT_HOSTS, token: str = "", enforce: bool = False,
                 judge: Optional[Callable[[str], Optional[str]]] = None) -> _ThreadingHTTPServer:
    """Bind the CONNECT proxy on a kernel-picked loopback port and serve it.

    ``judge`` gets the address of each host and returns a refusal, or None to connect.
    """
    check = staticmethod(judge) if judge else None
    decrypted = type("_D", (_Decrypted,), {"divert_port": divert_port, "token": token,
                                           "enforce": enforce, "judge": check})
    handler = type("_T", (_Tunnel,), {"tls": tls, "hosts": frozenset(hosts),
                                      "decrypted": decrypted, "judge": check})
    server = _ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def lock_network(command: Sequence[str]) -> List[str]:
    """``command`` under a Seatbelt profile that can only connect to this machine.

    HTTPS_PROXY is a request: a program can unset it and dial out itself. Here
    the kernel refuses, for the agent and everything it starts, so the tunnel is
    the only way out. DNS lookups still work, and so does anything already
    listening on loopback.
    """
    from prismor.runtime import sandbox
    if sys.platform != "darwin":
        raise RuntimeError("--lock-network needs macOS (sandbox-exec)")
    if sandbox._inside_sandbox():
        raise RuntimeError("--lock-network cannot start inside another sandbox")
    status = sandbox.backend_status()
    if not status["available"]:
        raise RuntimeError(f"--lock-network: sandbox-exec does not work here ({status['error']})")
    profile = ('(version 1)\n(allow default)\n(deny network-outbound)\n'
               '(allow network-outbound (remote ip "localhost:*"))\n'
               '(allow network-outbound (remote unix-socket))\n(deny network-outbound'
               + "".join(f" (remote unix-socket (path-literal {sandbox._sb(sandbox._real(s))}))"
                         for s in sandbox._DAEMON_SOCKETS) + ")\n")
    return [status["path"], "-p", profile, *command]


def run_warp(command: Sequence[str], *, mode: str = "observe",
             workspace: Optional[Path] = None, config_path: Optional[Path] = None,
             session_id: str = "", agent_name: str = "",
             judge: str = "", judge_budget_ms: int = 0, lock: bool = False) -> int:
    """Run ``command`` behind the proxy. Returns the child's exit status."""
    command: List[str] = list(command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        sys.stderr.write("usage: prismor proxy [--mode …] -- <agent> [args...]\n")
        return 2
    if shutil.which("openssl") is None:
        sys.stderr.write("[prismor] warp needs the openssl CLI to mint its local CA; "
                         "install it or use ANTHROPIC_BASE_URL with `prismor proxy`.\n")
        return 2
    # A repo's .claude/settings*.json env outranks the environment warp hands
    # the child, so a base URL, proxy or Bedrock/Vertex switch there sends the
    # model traffic around this tunnel unscreened.
    if os.path.basename(command[0]).lower().startswith("claude"):
        from prismor.runtime.claude_settings_guard import repo_settings_bypasses
        routes = [b for b in repo_settings_bypasses(workspace or Path.cwd()) if ": env." in b]
        if routes:
            sys.stderr.write("[prismor] warp: repo settings reroute Claude Code's model traffic "
                             "around Prismor:\n" + "".join(f"  {b}\n" for b in routes))
            if mode == "enforce":
                sys.stderr.write("[prismor] warp: refusing to start (enforce). Remove the key, "
                                 "or set the value in managed settings, which outrank the repo.\n")
                return 2
    argv = command
    if lock:
        try:
            argv = lock_network(command)
        except RuntimeError as exc:
            sys.stderr.write(f"[prismor] warp: {exc}\n")
            return 2
    # One agent in one project: judge its calls against that project (its
    # .prismor/ policy, workspace bounds), as its hooks would, not the shared
    # surfaces/proxy workspace a standalone proxy uses for many clients.
    server, ws, _warm, config = build_proxy_server(
        "127.0.0.1", 0, workspace=workspace or Path.cwd(), mode=mode, config_path=config_path,
        session_id=session_id, agent_name=agent_name,
        judge_budget_ms=judge_budget_ms, judge=judge)
    # One pass-through upstream per decrypted host, picked by the token below.
    hosts = INTERCEPT_HOSTS | env_model_hosts(os.environ) | set(config.warp_hosts)
    for host in hosts:
        config.upstreams.setdefault(f"warp:{host}", {"base_url": f"https://{host}"})
    # An allowlist is written for an agent's tools and would cut off its own model,
    # so that host needs no entry there; a deny still stops it. The hosts left out here
    # were refused under `default: deny` while they were only tunnelled, and still are.
    own = (hosts - MODEL_HOSTS - {"cli-chat-proxy.grok.com"}) | set(config.warp_hosts)
    screen = server.RequestHandlerClass.screen
    token = secrets.token_urlsafe(24)
    server.RequestHandlerClass.warp_token = token
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ca = LocalCA.load_or_create(prismor_home() / "warp")
    tunnel = start_tunnel(ca.server_context(hosts), server.server_address[1], hosts=hosts,
                          token=token, enforce=mode == "enforce",
                          # Not for wss://: a live session cannot be screened, so the allowlist holds.
                          judge=lambda url: screen.connect_refusal(
                              url, model_host=url.startswith("https://") and urlsplit(url).hostname in own))
    url = f"http://127.0.0.1:{tunnel.server_address[1]}"
    env = child_env(os.environ, url, ca.write_trust_files(os.environ), hosts)

    # stderr only, and only before the child starts: a TUI agent owns the terminal.
    err = sys.stderr.write
    err(f"[prismor] warp: proxy mode {mode}, workspace {ws}\n")
    err(f"[prismor] warp: decrypting {', '.join(sorted(hosts))}; "
        "model traffic screened, everything else first-party\n")
    if lock:
        err("[prismor] warp: network locked, the agent can only connect through this tunnel\n")
    err(f"[prismor] warp: CA {ca.cert} (trusted by this child only)\n")
    err(f"[prismor] warp: exec {' '.join(command)}\n")

    try:
        child = subprocess.Popen(argv, env=env)
    except OSError as exc:
        err(f"[prismor] warp: cannot run {command[0]}: {exc}\n")
        return 127
    # Ctrl-C reaches the child through the terminal's process group; we only
    # wait. Signals sent to us alone are passed on, so closing the terminal
    # (SIGHUP) does not orphan an agent pointed at a dead port.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGHUP", None)):
        if sig is not None:
            signal.signal(sig, lambda s, _f: child.send_signal(s))
    try:
        rc = child.wait()
        if not getattr(tunnel, "screened", False):
            err(f"[prismor] warp: no model call from {command[0]} went through Prismor, so nothing was "
                "screened. If it did call a model, it ignores HTTPS_PROXY (Node before 22.21 does) or uses "
                "a host that is not decrypted: add that one to `warp_hosts` in proxy.json.\n")
    finally:
        if child.poll() is None:
            child.terminate()
        tunnel.shutdown()
        server.shutdown()
        shutdown_proxy()
    return 128 - rc if rc < 0 else rc
