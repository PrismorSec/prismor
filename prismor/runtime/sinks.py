"""Telemetry sinks — forward Prismor findings to external systems.

Supported sink types (configured under ``settings.outputs`` in policy.yaml):

  outputs:
    - type: webhook
      url: https://siem.example.com/ingest
      headers: { "X-API-Key": "${SIEM_TOKEN}" }
    - type: syslog
      host: siem.example.com
      port: 514
      facility: local7
    - type: file
      path: ~/.prismor/audit.log
      format: json     # or: cef, ocsf
    - type: splunk              # Splunk HTTP Event Collector (OCSF body)
      url: https://splunk.example.com:8088/services/collector
      token: ${SPLUNK_HEC_TOKEN}
      sourcetype: prismor:prismor:ocsf
    - type: datadog            # Datadog Logs intake (OCSF body)
      api_key: ${DD_API_KEY}
      site: datadoghq.com
    - type: elastic            # Elasticsearch / OpenSearch _bulk (OCSF docs)
      url: https://es.example.com:9200
      api_key: ${ES_API_KEY}
    - type: sentinel           # Azure Monitor Logs Ingestion API
      endpoint: https://<dce>.ingest.monitor.azure.com
      dcr_id: dcr-...
      tenant_id: ${AZURE_TENANT_ID}
      client_id: ${AZURE_CLIENT_ID}
      client_secret: ${AZURE_CLIENT_SECRET}
    - type: s3                 # one NDJSON object of OCSF findings per call
      bucket: security-logs
      region: us-east-1
    - type: otel               # OpenTelemetry collector (OTLP/HTTP logs)
      endpoint: http://localhost:4318   # base URL; the sink appends /v1/logs
      headers: { "Authorization": "Bearer ${OTEL_TOKEN}" }
    - type: prismor              # first-party control-plane sink
      # No config needed — the device key + endpoint come from the enrolled
      # identity at ~/.prismor/identity.json (see `prismor enroll`). Sends a
      # *redacted* telemetry record by default; full content only when the
      # org's resolved policy sets full_capture: true.

Each sink receives one JSON event per finding. Dispatch is best-effort
and non-blocking — a sink failure logs a warning but never blocks the
user's tool call. The event's ``title`` and ``evidence`` are secret-scrubbed
(``_scrub_for_sink``) before any generic sink sees them.

The ``prismor`` sink is special: instead of the generic SIEM event built by
``_build_event``, it forwards the privacy-bounded record from
``prismor.runtime.telemetry`` so raw commands/secrets never leave the machine unless an
org admin has explicitly opted into full capture.
"""
from __future__ import annotations

from prismor.runtime.http_ua import user_agent as _http_user_agent

import json
import os
import re
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
    "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
    "local0": 16, "local1": 17, "local2": 18, "local3": 19,
    "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}
# Spool depth that forces a control-plane upload even between heartbeat
# ticks, so a burst of findings is not held back by a quiet minute.
FLUSH_BATCH = 50

_SEVERITY_TO_SYSLOG = {
    "CRITICAL": 2,  # critical
    "HIGH": 3,      # error
    "MEDIUM": 4,    # warning
    "LOW": 6,       # info
}


def _expand_env(value: Any) -> Any:
    """Substitute ${VAR} references in string values with os.environ."""
    if isinstance(value, str):
        return os.path.expandvars(value)
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


_SCRUB_FAILED = "[redacted: scrub failed]"
# Header / key=value credentials the cloak catalog has no fixed shape for
# (``Authorization: Bearer ...``, ``password=...``).
_KV_SECRET = re.compile(
    r"(?i)\b(bearer|token|secret|password|passwd|api[_-]?key)([\s=:\"']+)[^\s\"']{8,}")


def _scrub_for_sink(value: Any) -> Any:
    """Strip secret-shaped substrings before a value leaves for an external sink.

    Same pattern set the prismor sink scrubs with in full capture (built-in,
    custom and org cloak patterns) plus registered cloak values, connection-URL
    passwords and header/key=value credentials. Fails closed: any error yields
    a fixed placeholder, never the raw value.
    """
    if not isinstance(value, str) or not value:
        return value
    try:
        from prismor.runtime.cloaking.patterns import all_patterns
        from prismor.runtime.cloaking.runtime import mask_unregistered_keys, scrub_text
        from prismor.runtime.enterprise import telemetry as _telemetry
        from prismor.runtime.redaction import _URL_PASSWORD

        out = scrub_text(mask_unregistered_keys(value))
        out = _telemetry.scrub(out, _telemetry._compile_scrubbers(all_patterns()))
        out = _URL_PASSWORD.sub(r"\1[REDACTED]\3", out)
        return _KV_SECRET.sub(r"\1\2[REDACTED]", out)
    except Exception:
        return _SCRUB_FAILED


_IDENTITY_KEYS = (
    "device_id",
    "agent",
    "agent_name",
    "subagent_id",
    "user_id",
    "team_id",
    "org_id",
)


def _build_audit_provenance(audit_record: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Extract verifiable hash-chain and signature provenance from an audit
    trail record (see ``enterprise/audit_trail.py``).

    Returns ``None`` when no valid audit record is provided. Signature fields
    are omitted for unsigned chains so SIEMs can still verify chain continuity
    (``seq`` + ``prev_hash`` -> ``record_hash``) without expecting a signature.
    """
    if not isinstance(audit_record, dict):
        return None
    record_hash = audit_record.get("hash") or audit_record.get("record_hash")
    seq = audit_record.get("seq")
    if not record_hash or isinstance(seq, bool) or not isinstance(seq, int):
        return None

    raw_identity = audit_record.get("identity")
    if isinstance(raw_identity, dict):
        identity = {k: raw_identity.get(k) for k in _IDENTITY_KEYS}
    else:
        from prismor.runtime.enterprise import receipt_signing as _signing
        identity = _signing.signed_identity(audit_record)

    provenance: Dict[str, Any] = {
        "session_id": audit_record.get("session_id"),
        "seq": seq,
        "ts": audit_record.get("ts"),
        "record_hash": record_hash,
        "prev_hash": audit_record.get("prev_hash"),
        "identity": identity,
    }
    for key in ("authority_hash", "policy_version", "policy_profile_id", "policy_hash", "feed_hash"):
        if audit_record.get(key) is not None:
            provenance[key] = audit_record[key]

    signature = audit_record.get("signature")
    if signature:
        key_id = audit_record.get("signing_key_id") or audit_record.get("key_id")
        if audit_record.get("signing_alg"):
            provenance["signing_alg"] = audit_record["signing_alg"]
        if key_id:
            provenance["key_id"] = key_id
        if audit_record.get("signing_pubkey"):
            provenance["signing_pubkey"] = audit_record["signing_pubkey"]
        provenance["signature"] = signature
    return provenance


def _build_event(
    finding: Dict[str, Any],
    extra: Optional[Dict[str, Any]] = None,
    audit_record: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    event: Dict[str, Any] = {
        "@timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "prismor",
        "hostname": _hostname(),
        "severity": finding.get("severity"),
        "category": finding.get("category"),
        "rule_id": finding.get("ruleId"),
        "action": finding.get("action"),
        "title": _scrub_for_sink(finding.get("title")),
        "evidence": _scrub_for_sink(finding.get("evidence")),
        "session_id": (finding.get("id") or "").split(":", 1)[0] if ":" in (finding.get("id") or "") else None,
        "finding_id": finding.get("id"),
    }
    if extra:
        event.update(extra)
    audit = _build_audit_provenance(audit_record)
    if audit is not None:
        event["audit"] = audit
    return event


def _hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def _dispatch_webhook(cfg: Dict[str, Any], event: Dict[str, Any]) -> None:
    import urllib.request
    import urllib.error

    url = cfg.get("url")
    if not url:
        return
    headers = {"Content-Type": "application/json"}
    extra_headers = cfg.get("headers") or {}
    if isinstance(extra_headers, dict):
        for k, v in extra_headers.items():
            headers[str(k)] = str(v)
    timeout = float(cfg.get("timeout_seconds", 3))
    data = json.dumps(event).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # fixed or operator-configured URL  # nosec B310
        resp.read(16)  # drain


def _dispatch_syslog(cfg: Dict[str, Any], event: Dict[str, Any]) -> None:
    host = cfg.get("host", "127.0.0.1")
    port = int(cfg.get("port", 514))
    facility = _FACILITIES.get(str(cfg.get("facility", "local7")).lower(), 23)
    severity_name = str(event.get("severity", "LOW")).upper()
    severity = _SEVERITY_TO_SYSLOG.get(severity_name, 6)
    priority = (facility * 8) + severity
    tag = cfg.get("tag", "prismor")
    msg = json.dumps(event)
    payload = f"<{priority}>{datetime.now().strftime('%b %d %H:%M:%S')} {_hostname()} {tag}: {msg}"

    transport = str(cfg.get("transport", "udp")).lower()
    if transport == "tcp":
        with socket.create_connection((host, port), timeout=3) as sock:
            sock.sendall(payload.encode("utf-8") + b"\n")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(payload.encode("utf-8"), (host, port))


def _dispatch_file(cfg: Dict[str, Any], event: Dict[str, Any]) -> None:
    raw_path = cfg.get("path")
    if not raw_path:
        return
    path = Path(os.path.expanduser(str(raw_path)))
    path.parent.mkdir(parents=True, exist_ok=True)
    fmt = str(cfg.get("format", "json")).lower()
    if fmt == "cef":
        line = _format_cef(event)
    elif fmt == "ocsf":
        line = json.dumps(_format_ocsf(event))
    else:
        line = json.dumps(event)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def _dispatch_splunk_hec(cfg: Dict[str, Any], event: Dict[str, Any]) -> None:
    """Splunk HTTP Event Collector. Wraps the OCSF finding in the HEC envelope
    and authenticates with a token. Config: url, token, [sourcetype], [index]."""
    import urllib.request

    url = cfg.get("url")
    token = cfg.get("token")
    if not url or not token:
        return
    envelope: Dict[str, Any] = {"event": _format_ocsf(event), "sourcetype": cfg.get("sourcetype", "prismor:prismor:ocsf")}
    if cfg.get("index"):
        envelope["index"] = cfg["index"]
    data = json.dumps(envelope).encode("utf-8")
    headers = {"Authorization": f"Splunk {token}", "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 3))) as resp:  # fixed or operator-configured URL  # nosec B310
        resp.read(16)


def _dispatch_datadog(cfg: Dict[str, Any], event: Dict[str, Any]) -> None:
    """Datadog Logs intake. Sends the OCSF finding with a DD-API-KEY header.
    Config: api_key, [site] (default datadoghq.com), [service]."""
    import urllib.request

    api_key = cfg.get("api_key")
    if not api_key:
        return
    site = cfg.get("site", "datadoghq.com")
    url = cfg.get("url") or f"https://http-intake.logs.{site}/api/v2/logs"
    payload = {
        "ddsource": "prismor",
        "service": cfg.get("service", "prismor"),
        "ddtags": f"severity:{str(event.get('severity', '')).lower()},category:{event.get('category', '')}",
        "message": json.dumps(_format_ocsf(event)),
    }
    data = json.dumps([payload]).encode("utf-8")
    headers = {"DD-API-KEY": str(api_key), "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 3))) as resp:  # fixed or operator-configured URL  # nosec B310
        resp.read(16)


# Batch sinks take every event from one dispatch call in a single request:
# each request is a round trip on the hook path, and Elastic _bulk, the
# Azure Logs Ingestion API and an S3 object all accept many records at once.

def _post(url: str, data: bytes, headers: Dict[str, str], cfg: Dict[str, Any]) -> None:
    import urllib.request
    req = urllib.request.Request(url, data=data, headers=headers, method=cfg.get("_method", "POST"))
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 3))) as resp:  # operator-configured URL  # nosec B310
        resp.read(16)


def _dispatch_elastic(cfg: Dict[str, Any], events: List[Dict[str, Any]]) -> None:
    """Elasticsearch / OpenSearch ``_bulk``. One OCSF document per finding,
    plus ``@timestamp`` so the index sorts by time without a pipeline.
    Config: url, [index] (default prismor-findings), api_key | username+password."""
    url = str(cfg.get("url") or "").rstrip("/")
    if not url or not events:
        return
    import base64
    index = cfg.get("index", "prismor-findings")
    lines = []
    for event in events:
        lines.append(json.dumps({"create": {"_index": index}}))
        lines.append(json.dumps({"@timestamp": event.get("@timestamp"), **_format_ocsf(event)}))
    headers = {"Content-Type": "application/x-ndjson"}
    if cfg.get("api_key"):
        headers["Authorization"] = f"ApiKey {cfg['api_key']}"
    elif cfg.get("username"):
        pair = f"{cfg['username']}:{cfg.get('password', '')}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(pair).decode("ascii")
    _post(f"{url}/_bulk", ("\n".join(lines) + "\n").encode("utf-8"), headers, cfg)


_AZURE_TOKENS: Dict[str, Any] = {}
_AZURE_LOCK = threading.Lock()


def _azure_monitor_token(cfg: Dict[str, Any]) -> str:
    """Entra client-credentials token for the Logs Ingestion API, cached until
    two minutes before expiry. ``token`` in the config skips the exchange."""
    if cfg.get("token"):
        return str(cfg["token"])
    tenant, client, secret = cfg.get("tenant_id"), cfg.get("client_id"), cfg.get("client_secret")
    if not (tenant and client and secret):
        raise ValueError("sentinel needs tenant_id, client_id and client_secret (or token)")
    key = f"{tenant}:{client}"
    with _AZURE_LOCK:
        cached = _AZURE_TOKENS.get(key)
        if cached and cached[1] - 120 > time.time():
            return cached[0]
    import urllib.parse
    import urllib.request
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client,
        "client_secret": secret,
        "scope": "https://monitor.azure.com/.default",
    }).encode("ascii")
    authority = str(cfg.get("authority", "https://login.microsoftonline.com")).rstrip("/")
    req = urllib.request.Request(f"{authority}/{tenant}/oauth2/v2.0/token", data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 3))) as resp:  # operator-configured URL  # nosec B310
        reply = json.loads(resp.read())
    token = reply["access_token"]
    with _AZURE_LOCK:
        _AZURE_TOKENS[key] = (token, time.time() + float(reply.get("expires_in", 3600)))
    return token


def _sentinel_row(event: Dict[str, Any]) -> Dict[str, Any]:
    """One row of the custom table. Column names match the DCR stream in
    docs/telemetry-sinks.md; ``Ocsf`` keeps the full finding as dynamic."""
    return {
        "TimeGenerated": event.get("@timestamp"),
        "Severity": event.get("severity"),
        "Category": event.get("category"),
        "RuleId": event.get("rule_id"),
        "Action": event.get("action"),
        "Title": event.get("title"),
        "Evidence": event.get("evidence"),
        "Computer": event.get("hostname"),
        "SessionId": event.get("session_id"),
        "Agent": event.get("agent"),
        "Ocsf": _format_ocsf(event),
    }


def _dispatch_sentinel(cfg: Dict[str, Any], events: List[Dict[str, Any]]) -> None:
    """Microsoft Sentinel via the Azure Monitor Logs Ingestion API (the
    DCR-based API; the shared-key Data Collector API is retired).
    Config: endpoint (DCE ingestion URL), dcr_id (immutable id), [stream]
    (default Custom-PrismorFindings_CL), and tenant_id/client_id/client_secret."""
    endpoint = str(cfg.get("endpoint") or "").rstrip("/")
    dcr = cfg.get("dcr_id")
    if not endpoint or not dcr or not events:
        return
    stream = cfg.get("stream", "Custom-PrismorFindings_CL")
    url = f"{endpoint}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01"
    headers = {"Authorization": f"Bearer {_azure_monitor_token(cfg)}", "Content-Type": "application/json"}
    _post(url, json.dumps([_sentinel_row(e) for e in events]).encode("utf-8"), headers, cfg)


def _dispatch_s3(cfg: Dict[str, Any], events: List[Dict[str, Any]]) -> None:
    """One NDJSON object of OCSF findings per dispatch, under
    ``<prefix>/YYYY/MM/DD/<host>-<time>-<rand>.ndjson`` so Athena, Security
    Lake crawlers or a SIEM S3 input can pick it up. SigV4, stdlib only.
    Config: bucket, region, [prefix] (default prismor), [endpoint] for
    S3-compatible stores (path-style). Credentials from AWS_ACCESS_KEY_ID /
    AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN, or access_key/secret_key."""
    bucket, region = cfg.get("bucket"), cfg.get("region") or os.environ.get("AWS_REGION")
    if not bucket or not region or not events:
        return
    import hashlib
    import secrets
    from urllib.parse import urlsplit
    from prismor.runtime.sigv4 import sigv4_headers

    access = cfg.get("access_key") or os.environ.get("AWS_ACCESS_KEY_ID")
    secret = cfg.get("secret_key") or os.environ.get("AWS_SECRET_ACCESS_KEY")
    if not access or not secret:
        raise ValueError("s3 needs AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY")
    token = cfg.get("session_token") or os.environ.get("AWS_SESSION_TOKEN") or ""

    now = datetime.now(timezone.utc)
    prefix = str(cfg.get("prefix", "prismor")).strip("/")
    host_part = re.sub(r"[^A-Za-z0-9._-]", "_", _hostname())
    key = f"{prefix}/{now:%Y/%m/%d}/{host_part}-{now:%H%M%S}-{secrets.token_hex(4)}.ndjson".lstrip("/")
    if cfg.get("endpoint"):
        base = urlsplit(str(cfg["endpoint"]).rstrip("/"))
        host, path = base.netloc, f"{base.path}/{bucket}/{key}"
        scheme = base.scheme or "https"
    else:
        host, path, scheme = f"{bucket}.s3.{region}.amazonaws.com", f"/{key}", "https"

    data = ("\n".join(json.dumps(_format_ocsf(e)) for e in events) + "\n").encode("utf-8")
    content_sha = hashlib.sha256(data).hexdigest()
    headers = sigv4_headers(access_key=access, secret_key=secret, session_token=token,
                            region=region, service="s3", method="PUT", canonical_uri=path,
                            query="", payload=data, host=host, now=now,
                            extra_signed={"x-amz-content-sha256": content_sha})
    headers.update({"x-amz-content-sha256": content_sha, "Content-Type": "application/x-ndjson"})
    _post(f"{scheme}://{host}{path}", data, headers, {**cfg, "_method": "PUT"})


# OTLP severity numbers (spec): 9 INFO, 13 WARN, 17 ERROR, 21 FATAL.
_OTLP_SEVERITY = {"CRITICAL": 21, "HIGH": 17, "MEDIUM": 13, "LOW": 9}


def _otlp_attr(key: str, value: Any) -> Dict[str, Any]:
    """One OTLP KeyValue. Everything is stringified — findings carry free-form
    evidence and nested subjects, and a collector must never reject the batch
    over a type mismatch."""
    if isinstance(value, (dict, list)):
        value = json.dumps(value)
    return {"key": key, "value": {"stringValue": str(value)}}


def _format_otlp_logs(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map a Prismor finding event to an OTLP/JSON ExportLogsServiceRequest.

    Logs, not spans: a finding is a point-in-time detection, not a unit of work
    with a duration. Any OTel collector fans this out to Grafana, Datadog,
    Honeycomb and friends without Prismor knowing which one is downstream.
    """
    sev_name = str(event.get("severity", "LOW")).upper()
    try:
        ts = datetime.fromisoformat(str(event.get("@timestamp", "")).replace("Z", "+00:00"))
    except ValueError:
        ts = datetime.now(timezone.utc)

    # Everything _build_event and its `extra` produced, minus the fields already
    # carried by dedicated log-record/resource slots, becomes an attribute — so
    # runtime extras (agent, mode, workspace, subject) ride along untouched.
    skip = {"@timestamp", "severity", "title", "source", "hostname", "environment", "release"}
    attributes = [
        _otlp_attr(f"prismor.{k}", v)
        for k, v in event.items()
        if k not in skip and v is not None
    ]

    return {
        "resourceLogs": [{
            "resource": {"attributes": [
                _otlp_attr("service.name", "prismor"),
                _otlp_attr("host.name", event.get("hostname") or _hostname()),
            ] + [
                # Standard semantic-convention slots for the deployment labels.
                _otlp_attr(k, event[f]) for k, f in (
                    ("deployment.environment.name", "environment"),
                    ("service.version", "release"),
                ) if event.get(f)
            ]},
            "scopeLogs": [{
                "scope": {"name": "prismor.runtime.sinks"},
                "logRecords": [{
                    "timeUnixNano": str(int(ts.timestamp() * 1_000_000_000)),
                    "severityNumber": _OTLP_SEVERITY.get(sev_name, 9),
                    "severityText": sev_name,
                    "body": {"stringValue": event.get("title") or event.get("evidence") or "Prismor finding"},
                    "attributes": attributes,
                }],
            }],
        }],
    }


def _dispatch_otel(cfg: Dict[str, Any], event: Dict[str, Any]) -> None:
    """OTLP/HTTP logs exporter. Config: endpoint (base URL, /v1/logs appended
    unless already present), [headers], [timeout_seconds]."""
    import urllib.request

    endpoint = cfg.get("endpoint") or cfg.get("url")
    if not endpoint:
        return
    url = str(endpoint).rstrip("/")
    if not url.endswith("/v1/logs"):
        url = f"{url}/v1/logs"
    headers = {"Content-Type": "application/json"}
    extra_headers = cfg.get("headers") or {}
    if isinstance(extra_headers, dict):
        for k, v in extra_headers.items():
            headers[str(k)] = str(v)
    data = json.dumps(_format_otlp_logs(event)).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 3))) as resp:  # fixed or operator-configured URL  # nosec B310
        resp.read(16)  # drain


def _cef_escape_ext(value: Any) -> str:
    """Escape ArcSight CEF extension values (``\\``, ``=``, newlines)."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "")
        .replace("\n", "\\n")
    )


def _format_cef(event: Dict[str, Any]) -> str:
    """Minimal ArcSight CEF formatter — enough for Splunk/QRadar ingest."""
    sev_map = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3}
    severity = sev_map.get(str(event.get("severity", "")).upper(), 3)
    header = (
        "CEF:0|Prismor|Prismor|1.1.0|"
        f"{event.get('rule_id','unknown')}|"
        f"{event.get('title','finding')}|"
        f"{severity}"
    )
    extensions: Dict[str, Any] = {
        "act": event.get("action", ""),
        "cat": event.get("category", ""),
        "msg": event.get("evidence", ""),
        "dhost": event.get("hostname", ""),
        "rt": event.get("@timestamp", ""),
    }
    audit = event.get("audit")
    if isinstance(audit, dict):
        if audit.get("record_hash"):
            extensions["fileHash"] = audit["record_hash"]
        if audit.get("prev_hash"):
            extensions["oldFileHash"] = audit["prev_hash"]
        if isinstance(audit.get("seq"), int) and not isinstance(audit.get("seq"), bool):
            extensions["cn1"] = str(audit["seq"])
            extensions["cn1Label"] = "auditSeq"
        if audit.get("key_id"):
            extensions["cs1"] = audit["key_id"]
            extensions["cs1Label"] = "auditKeyId"
        if audit.get("signature"):
            extensions["cs2"] = audit["signature"]
            extensions["cs2Label"] = "auditSignature"
        if audit.get("authority_hash"):
            extensions["cs3"] = audit["authority_hash"]
            extensions["cs3Label"] = "authorityHash"
    ext_str = " ".join(
        f"{k}={_cef_escape_ext(v)}" for k, v in extensions.items() if v is not None and v != ""
    )
    return f"{header}|{ext_str}"


# OCSF severity_id: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High,
# 5 Critical, 6 Fatal. Map Prismor's four levels onto Low..Critical.
_OCSF_SEVERITY = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2}


def _format_ocsf(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map a Prismor finding event to an OCSF Detection Finding (class_uid 2004).

    OCSF (Open Cybersecurity Schema Framework) is the schema-standard format
    SIEMs such as Splunk, Datadog and Amazon Security Lake ingest natively, so
    findings land as structured detections rather than opaque blobs. Returns a
    dict (callers JSON-encode it). Activity is "Create" (1); type_uid is
    class_uid * 100 + activity_id = 200401.
    """
    ts = event.get("@timestamp")
    sev_name = str(event.get("severity", "LOW")).upper()
    unmapped: Dict[str, Any] = {
        "rule_id": event.get("rule_id"),
        "category": event.get("category"),
        "action": event.get("action"),
        "session_id": event.get("session_id"),
        "subject": event.get("subject"),
    }
    if event.get("audit"):
        unmapped["audit"] = event["audit"]
    return {
        "activity_id": 1,
        "category_uid": 2,            # Findings
        "class_uid": 2004,            # Detection Finding
        "type_uid": 200401,
        "severity_id": _OCSF_SEVERITY.get(sev_name, 2),
        "severity": sev_name.capitalize(),
        "status_id": 1,               # New
        "time": ts,
        "message": event.get("title") or event.get("evidence") or "Prismor finding",
        "metadata": {
            "product": {"name": "Prismor", "vendor_name": "Prismor", "version": "1.1.0"},
            "version": "1.1.0",       # OCSF schema version
            "log_name": "prismor",
        },
        "finding_info": {
            "title": event.get("title") or event.get("rule_id") or "finding",
            "uid": event.get("finding_id"),
            "types": [event.get("category")] if event.get("category") else [],
        },
        "evidences": [{"data": event.get("evidence")}] if event.get("evidence") else [],
        "observables": [
            {"name": "device.hostname", "type": "Hostname", "value": event.get("hostname")},
        ],
        # Prismor-specific fields under the OCSF "unmapped" escape hatch.
        "unmapped": unmapped,
    }


def _seal(rec: Dict[str, Any]) -> None:
    """Chain-link and sign a telemetry record in place.

    Tamper-evident chain link. Best-effort: a chain failure degrades to an
    unchained record (reported, not fatal) — telemetry must never block on
    chain state. Then an Ed25519 signature over {hash, ts, identity}: binds the
    immutable chain hash to the receipt's identity claims (non-repudiation + R6
    identity binding). Best-effort — no-op without `cryptography`, never fatal.
    """
    try:
        from prismor.runtime.enterprise import chain as _chain
        seq, prev_hash, digest = _chain.next_link(rec)
        rec["chain_seq"] = seq
        rec["prev_hash"] = prev_hash
        rec["hash"] = digest
    except Exception:
        pass
    try:
        from prismor.runtime.enterprise import receipt_signing as _signing
        _signing.sign_record(rec)
    except Exception:
        pass


def _dropped_record(drops: Dict[str, Any], device_id: Any) -> Dict[str, Any]:
    """One content-free record reporting spool records lost while offline, so
    the console's chain gap has a cause. Window and count go in ``title`` too:
    ``detail`` is only stored for full-capture orgs."""
    import uuid
    count = int(drops.get("count") or 0)
    first, last = drops.get("first_ts"), drops.get("last_ts")
    title = f"Offline telemetry spool dropped {count} record(s)"
    if first and last:
        title += f" from {first} to {last}"
    rec = {
        "schema": "prismor.runtime.telemetry.v1",
        "event_id": "evt_" + uuid.uuid4().hex,
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "type": "telemetry_dropped",
        "verdict": "observed",
        "title": title,
        "device_id": device_id,
        "count": count,
        "redacted": True,
        "detail": {"dropped": count, "first_ts": first, "last_ts": last},
    }
    from prismor.runtime.enterprise.capture import stamp_version
    stamp_version([rec])
    _seal(rec)
    return rec


def _dispatch_prismor(
    cfg: Dict[str, Any],
    findings: List[Dict[str, Any]],
    raw_event: Dict[str, Any],
    extra: Dict[str, Any],
) -> None:
    """First-party control-plane sink: batch-upload redacted telemetry records
    to prismor-web using the enrolled device key.

    No-op (silent) when the machine is not enrolled — the sink can be left on
    in default policy without effect until `prismor enroll` runs.
    """
    from prismor.runtime.enterprise import identity as _identity
    from prismor.runtime.enterprise import telemetry as _telemetry

    ident = _identity.load_identity()
    if not ident:
        return  # not enrolled — nothing to upload
    if _identity.revoked_backoff_active():
        return  # device key was rejected — don't hammer a control plane that said no

    full_capture = bool(cfg.get("full_capture", False))
    scrub_patterns: List[str] = []
    if full_capture:
        try:
            from prismor.runtime.cloaking.patterns import all_patterns
            scrub_patterns = all_patterns()
        except Exception:
            scrub_patterns = []
    # Data the org keeps from model providers does not go to us either: titles,
    # and under full capture or logPayloads the text the agent handled. If the
    # policy cannot be read, only the content-free record goes.
    from prismor.runtime.redaction import mask_pii
    workspace = Path(extra["workspace"]) if extra.get("workspace") else None

    def mask(value: str) -> str:
        return mask_pii(value, workspace)

    try:
        mask("")
    except Exception:
        mask = None  # type: ignore[assignment]
        full_capture = False
        raw_event = {k: v for k, v in raw_event.items() if k != "log_payloads"}

    device_extra = {
        **extra,
        "device_id": ident.get("device_id"),
    }
    try:
        from prismor.runtime.enterprise import remote_policy as _rp
        device_extra["policy_version"] = _rp.current_version()
        device_extra["policy_profile_id"] = _rp.current_profile_id()
    except Exception:
        pass
    records = []
    for finding in findings:
        rec = _telemetry.build_record(
            finding,
            raw_event,
            extra=device_extra,
            full_capture=full_capture,
            scrub_patterns=scrub_patterns,
            mask=mask,
        )
        _telemetry.assert_redacted(rec)  # fail closed if redacted path leaks
        _seal(rec)
        records.append(rec)

    if not records:
        return

    # A device that has never reported coverage sends it with its first
    # upload (immediately if that is a block, else on the next flush): the
    # console otherwise showed a device whose first record was a block as
    # "coverage not reported". Added after the redaction check on purpose --
    # device_status is not a finding record.
    first_status = None
    try:
        from prismor.runtime.enterprise.heartbeat import status_record_once
        _ws = extra.get("workspace")
        first_status = status_record_once(Path(_ws) if _ws else None)
    except Exception:
        first_status = None
    if first_status:
        records.insert(0, first_status)

    # SECURITY: the prismor sink carries the device-key bearer credential
    # (see upload_telemetry's Authorization header). A local policy.yaml could
    # otherwise set `url:` and redirect that credential to an attacker endpoint,
    # so the destination is PINNED to the enrolled identity's api_base and a
    # local `url` override is ignored for type:prismor.
    if cfg.get("url"):
        sys.stderr.write(
            "[prismor] ignoring `url` on the prismor sink — telemetry is pinned to the "
            "enrolled control plane (a local url override cannot redirect the device key)\n"
        )
    # Batch by default. One POST per finding was affordable while findings were
    # rare; under full_capture every evaluated call is a finding (runtime.py
    # synthesizes `audit-allowed` for the unflagged ones), so that is now one
    # request per tool call -- hundreds a minute from a busy agent, each one a
    # serverless invocation and a connection against the pooler.
    #
    # The offline spool is already an outbox with at-least-once delivery, so
    # observed/warned records ride it and ship on the next flush: the
    # heartbeat's 60s tick, or right here once FLUSH_BATCH have piled up.
    # Blocked verdicts still upload immediately -- an alert 60s late is not an
    # alert. Row volume at the control plane is unchanged; this is about
    # request amplification and keeping the hot path off the network.
    from prismor.runtime.enterprise import telemetry_spool as _spool

    timeout = float(cfg.get("timeout_seconds", 6))
    from prismor.runtime.hook_failclosed import SoftDeadline
    cut = False
    try:
        # The finding counts too: under extended capture an ask or a hit found
        # after the call ran is not recorded as "blocked", and is still an alert.
        if (any(r.get("verdict") == "blocked" for r in records)
                or any(_telemetry._verdict(f) == "blocked" for f in findings)):
            upload_telemetry(records, timeout=timeout)
        else:
            _spool.append(records)
            if _spool.pending_count() >= FLUSH_BATCH:
                upload_telemetry([], timeout=timeout)
    except SoftDeadline:
        cut = True  # the record may not be on disk yet: do not link to it
        raise
    finally:
        # Uploaded, or spooled for the next upload: the console has (or will
        # have) this exact event id, so a block message may link to it. A key
        # the server just rejected delivered nothing.
        if not cut and not _identity.revoked_backoff_active():
            for finding in findings:
                finding["onConsole"] = True


#: Set by upload_in_background(): the daemon thread that does the uploading.
_bg_thread: Optional[threading.Thread] = None
_bg_kick = threading.Event()
_BG_DRAIN_S = 20.0


def upload_in_background() -> None:
    """Take control-plane uploads off the calling thread, for a long-running
    server that answers on a deadline: Copilot Studio waits 1s, and an inline
    upload of a blocked verdict (or a spool flush) could take seconds. Records
    go to the spool and a daemon thread ships them at once, so the console
    still sees a block within moments. Observed records, which a hook leaves
    for the heartbeat tick, ship on the thread's own 20s drain: an idle
    server has no tick."""
    global _bg_thread
    if _bg_thread is not None:
        return

    def loop() -> None:
        while True:
            _bg_kick.wait(_BG_DRAIN_S)
            _bg_kick.clear()
            try:
                upload_telemetry([])
            except Exception as exc:  # spooled by upload_telemetry; the next kick retries
                sys.stderr.write(f"[prismor] telemetry upload deferred: {exc}\n")

    _bg_thread = threading.Thread(target=loop, name="prismor-telemetry", daemon=True)
    _bg_thread.start()



def _own_tests_on_real_home() -> bool:
    """True when Prismor's own test modules are loaded in a process that would
    upload as the developer's real enrolled device. tests/conftest.py sandboxes
    $HOME, but a test imported or run outside pytest (a script looping over a
    test's helper, ``python tests/test_x.py``) skipped it and sent thousands of
    session-less ``shell`` events from tempdir workspaces to the prod org."""
    tests_dir = Path(__file__).resolve().parents[2] / "tests"
    if not tests_dir.is_dir():
        return False  # an installed wheel ships no tests
    if not any(str(getattr(m, "__file__", "") or "").startswith(str(tests_dir))
               for m in list(sys.modules.values())):
        return False
    try:
        import pwd
        real = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".prismor"
    except (ImportError, KeyError):
        return False
    from prismor.runtime.enterprise import identity as _identity
    return _identity.prismor_home().resolve() == real.resolve()

def seal_if_uploadable(rec: Dict[str, Any]) -> bool:
    """Chain and sign ``rec`` only if ``upload_telemetry`` will keep it.

    A record sealed and then dropped (revoked backoff, no identity) moves the
    chain seq with nothing behind it, and the console reads the gap as
    tampering. Callers that send one record of their own use this first."""
    from prismor.runtime.enterprise import identity as _identity
    if _own_tests_on_real_home() or _identity.revoked_backoff_active():
        return False
    if not (_identity.load_identity() or _identity.keyless_identity()):
        return False
    _seal(rec)
    return True


def upload_telemetry(
    records: List[Dict[str, Any]],
    timeout: float = 6.0,
    url_base: Optional[str] = None,
) -> None:
    """Shared control-plane uploader for telemetry records (findings AND
    agent_activity heartbeats).

    Drains previously-spooled records (offline periods, slow control plane)
    into the batch — at-least-once delivery without a background daemon. On
    network failure the whole batch is spooled and the error re-raised (callers
    log it best-effort). On 401/403 the device is marked revoked and nothing is
    spooled — uploads stay rejected until re-enrollment.

    Short timeout on the hot path: a slow control plane (cold Neon/RDS) must
    never stall a developer's tool call; records that miss the window land in
    the spool and ride along with the next upload, so nothing is lost.
    """
    import urllib.request
    import urllib.error

    from prismor.runtime.enterprise import identity as _identity
    from prismor.runtime.enterprise import telemetry_spool as _spool

    if _own_tests_on_real_home():
        return
    from prismor.runtime.enterprise.capture import stamp_version
    stamp_version(records)
    ident = _identity.load_identity()
    if not ident and records and _identity.keyless_identity() is not None:
        _spool.append(records)  # system install: `prismor system-sync` uploads it
        return
    if not ident or _identity.revoked_backoff_active():
        return
    if _bg_thread is not None and threading.current_thread() is not _bg_thread:
        if records:
            _spool.append(records)
        _bg_kick.set()
        return

    # After a network/5xx failure, don't pay a connect timeout on every hook
    # call: spool and let a later call (heartbeat tick, flush) retry once the
    # backoff lapses. Blocked verdicts bypass it — an alert must be attempted.
    now = time.time()
    if _spool.backoff_active(now) and not any(r.get("verdict") == "blocked" for r in records):
        _spool.append(records)
        return

    # Hook budget guard (#1104): never let a slow telemetry POST push a hook
    # past its watchdog. Spooling preserves at-least-once delivery for the next
    # flush without losing any records.
    from prismor.runtime.hook_failclosed import time_left
    left = time_left()
    if left is not None:
        if left <= 1.5:
            if records:
                _spool.append(records)
            from prismor.runtime import perf
            perf.degraded("telemetry_upload:budget")
            return
        timeout = min(timeout, max(0.5, left - 1.0))

    # Server caps batches at 500 events.
    batch, claimed = _spool.claim(max(0, 500 - len(records)), records)
    if not batch:
        return

    base = str(url_base or ident.get("api_base") or _identity.api_base()).rstrip("/")
    url = base if base.endswith("/ingest") else f"{base}/api/telemetry/ingest"
    body = json.dumps({
        "org_id": ident.get("org_id"),
        "device_id": ident.get("device_id"),
        "events": batch,
    }).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {ident.get('device_key')}",
    }
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    req.add_header("User-Agent", _http_user_agent())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # fixed or operator-configured URL  # nosec B310
            resp.read(16)  # drain
        _spool.settle(claimed)
        _identity.clear_revoked()
        _spool.clear_backoff()
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            _spool.settle(claimed)
            # The control plane rejected our device key: revoked (or deleted).
            # Org policy is dropped (scope resolves local); built-in and
            # project rules keep running.
            _identity.mark_revoked(f"telemetry upload rejected ({exc.code})")
            sys.stderr.write(
                "[prismor] this device was removed or revoked by your org admin "
                f"({exc.code}) — org policy no longer applies and nothing is reported to the org; "
                "the built-in and project rules still run. Re-link with: prismor enroll <token>\n"
            )
            return
        _spool.append(batch)
        _spool.settle(claimed)
        # Over quota (402), too large (413) and rate-limited (429) fail the same
        # way on the next call: back off like a 5xx instead of re-posting the
        # spool on every tool call.
        # ponytail: a 413 batch re-sends whole after backoff; split it if a
        # proxy body limit (not the 500-event cap) ever triggers this.
        if exc.code >= 500 or exc.code in (402, 413, 429):
            _spool.note_upload_failure(now)
        raise
    except (urllib.error.URLError, OSError):
        _spool.append(batch)
        _spool.settle(claimed)
        _spool.note_upload_failure(now)
        raise

    # Back online: report anything the spool had to drop while we weren't, as
    # one chained + signed record. The counter is reset as it's taken; if this
    # upload fails the record rides the spool like any other.
    drops = _spool.take_drops()
    if drops:
        try:
            upload_telemetry([_dropped_record(drops, ident.get("device_id"))], timeout=timeout)
        except Exception:
            pass


_DISPATCHERS = {
    "webhook": _dispatch_webhook,
    "syslog": _dispatch_syslog,
    "file": _dispatch_file,
    "splunk": _dispatch_splunk_hec,
    "datadog": _dispatch_datadog,
    "otel": _dispatch_otel,
}

#: Sinks that take the whole list of events from one dispatch call.
_BATCH_DISPATCHERS = {
    "elastic": _dispatch_elastic,
    "sentinel": _dispatch_sentinel,
    "s3": _dispatch_s3,
}

#: Entry-point group for sinks shipped outside this package. The entry point
#: name is the sink ``type``; the target is a module with any of
#: ``dispatch_events(cfg, events)``, ``dispatch_inventory(cfg, rows)`` and the
#: lifecycle hooks ``start_background``, ``exit_flush``, ``system_sync`` and
#: ``doctor`` (each takes the policy ``outputs`` or None). ``system_sync`` runs
#: as the user who owns $PRISMOR_HOME, not as root. Events and rows are
#: built by this module, so a plugin only sees what the builtin sinks see.
SINK_PLUGIN_GROUP = "prismor.sinks"
_SINK_PLUGINS: Optional[Dict[str, Any]] = None


def sink_plugins() -> Dict[str, Any]:
    """Installed sink plugins by type. A plugin that fails to import is skipped."""
    global _SINK_PLUGINS
    if _SINK_PLUGINS is None:
        found: Dict[str, Any] = {}
        try:
            from importlib.metadata import entry_points
            eps = list(entry_points(group=SINK_PLUGIN_GROUP))
        except Exception:
            eps = []
        for ep in eps:
            try:
                found[ep.name.lower()] = ep.load()
            except Exception:
                continue
        _SINK_PLUGINS = found
    return _SINK_PLUGINS


def run_sink_hook(name: str, outputs: Optional[List[Dict[str, Any]]] = None) -> List[Any]:
    """Call lifecycle hook ``name`` on every plugin. Never raises; returns results."""
    results: List[Any] = []
    for kind, plugin in sink_plugins().items():
        fn = getattr(plugin, name, None)
        if fn is None:
            continue
        try:
            results.append(fn(outputs))
        except Exception as exc:
            sys.stderr.write(f"[prismor] sink {kind!r} {name} failed: {exc.__class__.__name__}\n")
    return results


def dispatch(
    findings: List[Dict[str, Any]],
    sinks: List[Dict[str, Any]],
    extra: Optional[Dict[str, Any]] = None,
    raw_event: Optional[Dict[str, Any]] = None,
    audit_record: Optional[Dict[str, Any]] = None,
) -> None:
    """Send each finding to each configured sink. Errors are swallowed with
    a warning on stderr so telemetry never blocks the user.

    The ``prismor`` control-plane sink is batched and privacy-bounded — it
    receives the raw event (to build a redacted record) rather than the generic
    SIEM event the other sinks consume. When ``audit_record`` is supplied (the
    chained/signed dict returned by ``audit_trail.append_action_record``),
    generic sink events embed its verifiable provenance under ``audit``.
    """
    if not findings or not sinks:
        return
    from prismor.runtime.enterprise import telemetry as _telemetry
    extra = {**_telemetry.deployment_labels(), **(extra or {})}

    # First-party control-plane sinks are batched separately.
    prismor_sinks = [s for s in sinks if str((s or {}).get("type", "")).lower() == "prismor"]
    generic_sinks = [s for s in sinks if str((s or {}).get("type", "")).lower() != "prismor"]

    for sink_cfg in prismor_sinks:
        sink = _expand_env(sink_cfg)
        try:
            _dispatch_prismor(sink, findings, raw_event or {}, extra)
        except Exception as exc:
            sys.stderr.write(f"[prismor] sink 'prismor' failed: {exc}\n")
    # Only the other sinks take the event built below, and scrubbing it works
    # out every encoded form of every vault value.
    if not generic_sinks:
        return

    events: List[Dict[str, Any]] = []
    for finding in findings:
        event = _build_event(finding, extra=extra, audit_record=audit_record)
        events.append(event)
        for sink_cfg in generic_sinks:
            sink = _expand_env(sink_cfg)
            kind = str(sink.get("type", "")).lower()
            disp = _DISPATCHERS.get(kind)
            if not disp:
                continue
            try:
                disp(sink, event)
            except Exception as exc:
                sys.stderr.write(f"[prismor] sink {kind!r} failed: {exc}\n")
    for sink_cfg in generic_sinks:
        kind = str((sink_cfg or {}).get("type", "")).lower()
        if kind in _DISPATCHERS:
            continue
        if kind in _BATCH_DISPATCHERS:
            try:
                _BATCH_DISPATCHERS[kind](_expand_env(sink_cfg), events)
            except Exception as exc:
                # The message may carry a token or URL; the class name cannot.
                sys.stderr.write(f"[prismor] sink {kind!r} failed: {exc.__class__.__name__}\n")
            continue
        plugin_fn = getattr(sink_plugins().get(kind), "dispatch_events", None)
        if plugin_fn is None:
            continue
        try:
            plugin_fn(_expand_env(sink_cfg), events)
        except Exception as exc:
            # The message may carry a token or URL; the class name cannot.
            sys.stderr.write(f"[prismor] sink {kind!r} failed: {exc.__class__.__name__}\n")


# ── inventory sinks ──────────────────────────────────────────────────────────

def _scrub_obj(value: Any) -> Any:
    """Scrub every string in an inventory payload. Fails closed per string."""
    if isinstance(value, str):
        return _scrub_for_sink(value)
    if isinstance(value, dict):
        return {str(k): _scrub_obj(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_obj(v) for v in value]
    return value


def _dispatch_splunk_inventory(cfg: Dict[str, Any], record: Dict[str, Any]) -> None:
    """HEC event is the inventory record, not an OCSF finding."""
    import urllib.request
    url = cfg.get("url")
    token = cfg.get("token")
    if not url or not token:
        return
    envelope = {
        "event": record,
        "sourcetype": cfg.get("sourcetype", "prismor:inventory"),
    }
    if cfg.get("index"):
        envelope["index"] = cfg["index"]
    data = json.dumps(envelope).encode("utf-8")
    headers = {"Authorization": f"Splunk {token}", "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    req.add_header("User-Agent", _http_user_agent())
    with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 3))) as resp:  # operator-configured URL  # nosec B310
        resp.read(16)


def dispatch_inventory(records: List[Dict[str, Any]], sinks: List[Dict[str, Any]]) -> None:
    """Send inventory records to ``settings.outputs`` sinks. Best-effort.

    Rows are scrubbed here, before any sink (builtin or plugin) sees them.
    """
    if not records or not sinks:
        return
    rows = [_scrub_obj(record) for record in records]
    for sink_cfg in sinks:
        if not isinstance(sink_cfg, dict):
            # e.g. `sinks: [my-siem]`. Raising here would starve the sinks after it.
            sys.stderr.write("[prismor] inventory sink entry is not a mapping; skipped\n")
            continue
        sink = _expand_env(sink_cfg)
        kind = str(sink.get("type", "")).lower()
        try:
            if kind == "file":
                for row in rows:
                    _dispatch_file(sink, row)
            elif kind == "webhook":
                _dispatch_webhook(sink, rows)
            elif kind == "syslog":
                for row in rows:
                    _dispatch_syslog(sink, row)
            elif kind == "splunk":
                for row in rows:
                    _dispatch_splunk_inventory(sink, row)
            elif kind == "datadog":
                for row in rows:
                    _dispatch_datadog(sink, {
                        "severity": str((row.get("risk") or {}).get("level") or "LOW").upper(),
                        "title": f"{row.get('kind')}:{row.get('name')}",
                        "evidence": row.get("entity_key") or "",
                        "category": "inventory",
                    })
            elif kind == "otel":
                for row in rows:
                    _dispatch_otel(sink, {
                        "severity": str((row.get("risk") or {}).get("level") or "LOW").upper(),
                        "title": f"{row.get('kind')}:{row.get('name')}",
                        "evidence": row.get("entity_key") or "",
                        "hostname": (row.get("location") or {}).get("hostname"),
                    })
            elif kind in _BATCH_DISPATCHERS:
                _BATCH_DISPATCHERS[kind](sink, [{
                    "@timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "severity": str((row.get("risk") or {}).get("level") or "LOW").upper(),
                    "title": f"{row.get('kind')}:{row.get('name')}",
                    "evidence": row.get("entity_key") or "",
                    "category": "inventory",
                    "hostname": (row.get("location") or {}).get("hostname"),
                } for row in rows])
            else:
                plugin_fn = getattr(sink_plugins().get(kind), "dispatch_inventory", None)
                if plugin_fn is None:
                    sys.stderr.write(f"[prismor] inventory sink {kind!r} is not installed\n")
                else:
                    plugin_fn(sink, rows)
        except Exception as exc:
            sys.stderr.write(f"[prismor] inventory sink {kind!r} failed: {exc.__class__.__name__}\n")
