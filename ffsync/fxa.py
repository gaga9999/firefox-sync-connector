"""Firefox Accounts access via the browser OAuth flow (PKCE + scoped-key transport).

No password ever passes through this package: the user logs in inside their own
browser window, which also sidesteps the Fastly anti-bot challenge.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlencode, urlparse, parse_qs

import requests

from . import crypto

FXA_AUTHORIZE_URL = "https://accounts.firefox.com/authorization"
FXA_TOKEN_URL = "https://oauth.accounts.firefox.com/v1/token"

# Trusted public client ("Firefox for Android"); its registered redirect is
# the accounts.firefox.com success page, so we read the code from the URL bar.
FXA_CLIENT_ID = "a2270f727f45f648"
FXA_REDIRECT_URI = "https://accounts.firefox.com/oauth/success/a2270f727f45f648"

OLDSYNC_SCOPE = "https://identity.mozilla.com/apps/oldsync"
REQUEST_TIMEOUT = 30.0
USER_AGENT = "ffsync-python-connector/0.1"


class FxAError(Exception):
    def __init__(self, message: str, status: int | None = None, body: object = None):
        super().__init__(message)
        self.status = status
        self.body = body


class ScopedKeysFlow:
    """Holds the ephemeral ECDH keypair used for the keys_jwe transport."""

    def __init__(self):
        self._private, self.keys_jwk_param = crypto.generate_keys_jwk()

    def decrypt_keys_jwe(self, jwe: str) -> dict[str, dict]:
        """Decrypt the token-endpoint keys_jwe into {scope: {k, kid, ...}}."""
        plaintext = crypto.decrypt_jwe_ecdh_es(jwe, self._private)
        return json.loads(plaintext)


def generate_pkce() -> tuple[str, str]:
    """Returns (code_verifier, code_challenge)."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode().rstrip("=")
    return verifier, challenge


def build_authorization_url(flow: ScopedKeysFlow, state: str) -> tuple[str, str]:
    """Returns (browser URL, code_verifier)."""
    verifier, challenge = generate_pkce()
    params = {
        "client_id": FXA_CLIENT_ID,
        "state": state,
        "scope": OLDSYNC_SCOPE,
        "access_type": "offline",
        "keys": "true",
        "keys_jwk": flow.keys_jwk_param,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "redirect_uri": FXA_REDIRECT_URI,
        "entrypoint": "ffsync-connector",
    }
    return f"{FXA_AUTHORIZE_URL}?{urlencode(params)}", verifier


def extract_code(pasted: str) -> str:
    """Accept a bare authorization code, the full success URL, or a URL fragment."""
    text = pasted.strip()
    if "://" in text or "/" in text:
        parsed = urlsplit_qs(text)
        for key in ("code",):
            if key in parsed:
                return parsed[key][0]
        raise FxAError("no 'code' parameter found in pasted URL")
    return text


def urlsplit_qs(url: str) -> dict[str, list[str]]:
    parts = urlparse(url)
    return parse_qs(parts.query)


def trade_code(code: str, verifier: str) -> dict:
    """Exchange the authorization code for tokens (+ keys_jwe)."""
    body = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": FXA_CLIENT_ID,
        "code_verifier": verifier,
        "redirect_uri": FXA_REDIRECT_URI,
    }
    return _token_endpoint(body)


def refresh_access_token(refresh_token: str) -> dict:
    body = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": FXA_CLIENT_ID,
        "scope": OLDSYNC_SCOPE,
        "ttl": 3600,
    }
    return _token_endpoint(body)


def _token_endpoint(body: dict, retry_on_401: bool = True) -> dict:
    resp = requests.post(FXA_TOKEN_URL, json=body, timeout=REQUEST_TIMEOUT,
                         headers={"User-Agent": USER_AGENT})
    # FxA occasionally answers transiently with a stale-signature 401 on refresh;
    # the client below handles that upstream. Here we surface real errors.
    if resp.status_code == 401 and retry_on_401:
        time.sleep(1.0)
        return _token_endpoint(body, retry_on_401=False)
    if resp.status_code != 200:
        try:
            detail = resp.json()
        except ValueError:
            detail = resp.text
        raise FxAError(f"OAuth token endpoint returned {resp.status_code}", resp.status_code, detail)
    return resp.json()


def unwrap_sync_key(keys_jwe: str, flow: ScopedKeysFlow) -> tuple[str, str]:
    """keys_jwe -> (k_b64url, kid) for the oldsync scope."""
    bundles = flow.decrypt_keys_jwe(keys_jwe)
    if OLDSYNC_SCOPE not in bundles:
        raise FxAError("keys_jwe does not contain the oldsync scope")
    key = bundles[OLDSYNC_SCOPE]
    if "k" not in key or "kid" not in key:
        raise FxAError("oldsync scoped key lacks 'k'/'kid'")
    return key["k"], key["kid"]