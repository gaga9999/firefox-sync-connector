"""Interactive-login assist for non-interactive environments.

Phase 1:  .venv/Scripts/python.exe login_assist.py begin
          -> writes login_pending.json (PKCE verifier + ephemeral ECDH key +
             state) and opens/prints the authorization URL.

Phase 2:  .venv/Scripts/python.exe login_assist.py complete "<pasted>"
          -> trades the code, decrypts keys_jwe, saves session.json.
             (paste the 'oauth/success/...' URL from the address bar, or just
             the code; the state from the URL is cross-checked)

login_pending.json holds short-lived login secrets and is deleted afterwards.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import webbrowser

REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)

PENDING = os.path.join(REPO, "login_pending.json")
SESSION = os.path.join(REPO, "session.json")


def begin() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    from ffsync.connector import FSyncConnector, fxa_secrets_state
    from ffsync.fxa import ScopedKeysFlow, build_authorization_url

    flow = ScopedKeysFlow()
    state = fxa_secrets_state()
    url, verifier = build_authorization_url(flow, state)

    priv = flow._private.private_numbers().private_value
    with open(PENDING, "w") as fh:
        json.dump({"state": state, "verifier": verifier, "d": priv,
                   "expires": time.time() + 600}, fh)

    webbrowser.open_new(url)
    print("Browser window opened (close it if you don't want to log in).")
    print()
    print("AUTHORIZATION URL - paste manually if the browser did not open:")
    print()
    print(url)
    print()
    print("After logging in, the address bar shows something like:")
    print("  https://accounts.firefox.com/oauth/success/a2270f727f45f648?code=...&state=...")
    print("Then run:")
    print('  .venv\\Scripts\\python.exe login_assist.py complete "<pasted URL or code>"')


def complete(pasted: str) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    from ffsync.fxa import ScopedKeysFlow, extract_code, trade_code, unwrap_sync_key
    from ffsync.client import StorageError, SyncClient
    from ffsync.connector import FSyncConnector
    from ffsync.crypto import key_bundle_from_master_b64u
    from ffsync.session import SyncSession

    if not os.path.isfile(PENDING):
        raise SystemExit("no login_pending.json - run 'begin' first")
    with open(PENDING) as fh:
        pending = json.load(fh)
    if pending["expires"] < time.time():
        raise SystemExit("login attempt expired (>10 min) - run 'begin' again")

    priv = ec.derive_private_key(pending["d"], ec.SECP256R1())
    flow = ScopedKeysFlow()
    flow._private = priv  # decrypt-only reuse of the ephemeral transport key

    state_in_url = re.search(r"[?&]state=([A-Za-z0-9_\-]+)", pasted or "")
    if state_in_url and state_in_url.group(1) != pending["state"]:
        raise SystemExit("state mismatch - paste the URL of THIS login attempt")

    code = extract_code(pasted)
    resp = trade_code(code, pending["verifier"])
    if not resp.get("access_token") or "keys_jwe" not in resp:
        raise SystemExit(f"incomplete token response (scopes: {resp.get('scope')})")

    k_b64u, kid = unwrap_sync_key(resp["keys_jwe"], flow)
    enc, mac = key_bundle_from_master_b64u(k_b64u)

    session = SyncSession(
        mail=None,
        access_token=resp["access_token"],
        refresh_token=resp["refresh_token"],
        expires_at=time.time() + float(resp.get("expires_in", 3600)),
        sync_enc_key=enc,
        sync_hmac_key=mac,
        key_id=kid,
    )
    client = SyncClient(session, SESSION)
    session.save(SESSION)

    try:
        client._fetch_crypto_keys()
        print(f"OK - logged in ({len(session.bulk_keys) - 1} collections keyed); "
              f"session saved to {SESSION}")
    except StorageError as exc:
        print(f"WARN: session saved, but crypto/keys failed: {exc}")
        print(f"      keyID={kid}")

    os.remove(PENDING)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "complete":
        complete(" ".join(sys.argv[2:]))
    elif len(sys.argv) >= 2 and sys.argv[1] == "begin":
        begin()
    else:
        print(__doc__)