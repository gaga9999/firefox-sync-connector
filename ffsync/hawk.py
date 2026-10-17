"""HAWK request authentication for the Sync storage API + FxA Hawk-token auth."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from urllib.parse import urlsplit

from . import crypto


def _hawk_digest(content_type: str, body: str) -> str:
    raw = hashlib.sha256(("hawk.1.payload\n" + content_type + "\n" + body + "\n").encode()).digest()
    return crypto.b64_encode(raw)


def calc_hawk_auth(method: str, request_uri: str, body: str,
                   content_type: str, hawk_key: bytes, hawk_id: str,
                   algorithm: str = "sha256", ts_offset: int = 0) -> str:
    if algorithm != "sha256":
        raise ValueError(f"unsupported hawk hash algorithm {algorithm!r}")

    url = urlsplit(request_uri)
    host = url.hostname or ""
    port = url.port or (443 if url.scheme == "https" else 80)

    # payload hash only for requests that send a body
    digest = _hawk_digest(content_type, body) if (method != "GET" and body) else ""

    nonce = crypto.b64_encode(secrets.token_bytes(5))
    ts = str(int(time.time()) + ts_offset)

    path = url.path or "/"
    if url.query:
        path += "?" + url.query

    sig_str = "\n".join([
        "hawk.1.header",
        ts,
        nonce,
        method,
        path,
        host.lower(),
        str(port).lower(),
        digest,
        "",
        "",
    ])
    mac = crypto.b64_encode(hmac.new(hawk_key, sig_str.encode(), hashlib.sha256).digest())

    hdr = f'Hawk id="{hawk_id}", mac="{mac}", ts="{ts}", nonce="{nonce}"'
    if digest:
        hdr += f', hash="{digest}"'
    return hdr


def hawk_token_credentials(token: bytes, token_type: str) -> tuple[str, bytes]:
    """Derive (hawk-id, hawk-key) from an FxA token (sessionToken/keyFetchToken).
    Returns (id, authKey); the third derived 32 bytes are the bundle key."""
    material = crypto.hkdf_bytes(token, f"identity.mozilla.com/picl/v1/{token_type}", 3 * 32)
    return material[:32].hex(), material[32:64]