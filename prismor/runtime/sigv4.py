"""AWS Signature Version 4, stdlib only.

A leaf module: the proxy, the MCP gateway and the S3 telemetry sink all sign
requests, and none of them should import another to do it.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from typing import Dict, Optional


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def aws_canonical_path(path: str) -> str:
    """The path AWS canonicalizes to -- which is also the one we must send.

    A Bedrock model id carries a colon (``...-v2:0``), and SigV4 signs the
    percent-encoded path, so signing the raw one yields a 403 that reads like a
    bad credential. Decoding first makes this idempotent whether or not the
    client already encoded it.
    """
    from urllib.parse import quote, unquote
    return quote(unquote(path or "/"), safe="/~") or "/"


def _canonical_query(query: str) -> str:
    """SigV4 canonical query string: params sorted, each part re-encoded.

    Decode before encoding: the incoming query is already percent-encoded, and
    quoting it again turns ``one%20two`` into ``one%2520two``.
    """
    if not query:
        return ""
    from urllib.parse import quote, unquote
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        name, _, value = part.partition("=")
        pairs.append((quote(unquote(name), safe="-_.~"),
                      quote(unquote(value), safe="-_.~")))
    return "&".join(f"{n}={v}" for n, v in sorted(pairs))


def sigv4_headers(*, access_key: str, secret_key: str, session_token: str,
                  region: str, service: str, method: str, canonical_uri: str,
                  query: str, payload: bytes, host: str,
                  now: Optional[datetime] = None,
                  extra_signed: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """AWS SigV4 for one request, stdlib only.

    Pinned by a signature computed from the published AWS example credentials
    in ``tests/test_proxy_cloud_auth.py``: a signer that is subtly wrong fails
    as a 403 from the provider, which reads like a credential problem and not
    like a bug here.
    """
    now = now or datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload or b"").hexdigest()

    # Canonical headers must be sorted by lowercased name. ``extra_signed``
    # is for services that require more signed headers (S3 wants
    # x-amz-content-sha256); the caller still sends them.
    signed = {"host": host, "x-amz-date": amz_date}
    if session_token:
        signed["x-amz-security-token"] = session_token
    for name, value in (extra_signed or {}).items():
        signed[name.lower()] = value
    canonical_headers = "".join(f"{n}:{signed[n]}\n" for n in sorted(signed))
    signed_headers = ";".join(sorted(signed))

    # SigV4 URI-encodes each path segment twice for every service but S3: the
    # wire path's ``%3A`` (a Bedrock model id's colon) is signed as ``%253A``.
    uri = aws_canonical_path(canonical_uri)
    if service != "s3":
        from urllib.parse import quote
        uri = quote(uri, safe="/~")
    canonical_request = "\n".join([
        method, uri, _canonical_query(query),
        canonical_headers, signed_headers, payload_hash,
    ])
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    key = _sign(("AWS4" + secret_key).encode("utf-8"), datestamp)
    for part in (region, service, "aws4_request"):
        key = _sign(key, part)
    signature = hmac.new(key, string_to_sign.encode("utf-8"),
                         hashlib.sha256).hexdigest()

    out = {
        "x-amz-date": amz_date,
        "authorization": (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                          f"SignedHeaders={signed_headers}, Signature={signature}"),
    }
    if session_token:
        out["x-amz-security-token"] = session_token
    return out
