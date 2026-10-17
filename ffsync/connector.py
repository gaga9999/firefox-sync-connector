"""High-level Firefox Sync connector: browser login, collections, tabs, bookmarks, passwords."""

from __future__ import annotations

import datetime as dt
import json
import time
import webbrowser
from typing import Any, Optional

from . import fxa
from .client import SyncClient, StorageError
from .fxa import ScopedKeysFlow
from .crypto import key_bundle_from_master_b64u
from .session import DEFAULT_SESSION_FILE, DEFAULT_TOKEN_SERVER, SyncSession

from cryptography.exceptions import InvalidTag


class FSyncConnector:
    """One object = one logged-in Firefox Sync session.

    Usage:
        conn = FSyncConnector()
        conn.login()                 # only the first time (opens a browser)
        for tab in conn.tabs():
            print(tab["client_name"], tab["title"], tab["url"])
    """

    def __init__(self, session_path: str = DEFAULT_SESSION_FILE,
                 token_server: Optional[str] = None):
        self.session_path = session_path
        # explicit override wins; otherwise the value persisted at login time
        # (default = Mozilla hosted); lets the connector target a self-hosted
        # syncstorage-rs instance (e.g. a NAS) with the same FxA login
        self._token_server_override = token_server
        self.session: Optional[SyncSession] = None
        self.client: Optional[SyncClient] = None

    # ================================================================== session

    def connect(self) -> "FSyncConnector":
        """Load the persisted session (no network). Raises FileNotFoundError if
        not logged in yet - call login() first."""
        self.session = SyncSession.get(self.session_path)
        ts = self._token_server_override or self.session.token_server
        self.client = SyncClient(self.session, self.session_path, token_server_url=ts)
        return self

    @property
    def logged_in(self) -> bool:
        return self.session is not None

    def status(self) -> dict:
        sess = self.connect().session
        return {
            "mail": sess.mail,
            "expires_at": datetime_str(sess.expires_at),
            "seconds_left": round(sess.expires_in, 1),
            "key_id": sess.key_id,
            "cached_bulk_keys": sorted(sess.bulk_keys.keys()),
        }

    # ==================================================================== login

    def login(self, mail: Optional[str] = None, device_name: Optional[str] = None,
              token_server: Optional[str] = None) -> None:
        """Run once: opens the default browser on the Firefox Accounts login page;
        the user logs in (incl. any 2FA); then paste the code from the address
        bar (the whole success-URL or just the `code` parameter).
        The session (OAuth tokens + sync keys) is persisted to session_path.
        token_server: override for self-hosted syncstorage-rs/tokenserver deployments
        (defaults to Mozilla hosted)."""
        flow = ScopedKeysFlow()
        state = fxa_secrets_state()
        url, verifier = fxa.build_authorization_url(flow, state)

        print()
        print("=== Firefox Sync login (browser-assisted) ===")
        print()
        print("Opening your browser - please log in to your Firefox Account there.")
        print("After the login the page redirects to 'oauth/success/...'; the URL")
        print("contains the code, e.g.:  ...?code=8f0b3c...&state=...")
        print()
        print(f"If the browser does not open, paste this URL manually:")
        print(f"  {url}")
        print()
        webbrowser.open_new(url)

        pasted = input("Paste the success-URL (or just the code) here > ").strip()
        code = fxa.extract_code(pasted)

        resp = fxa.trade_code(code, verifier)
        if "keys_jwe" not in resp or not resp.get("access_token"):
            raise fxa.FxAError(
                f"incomplete token response (scopes: {resp.get('scope')}) - "
                "login flow must be retried with keys"
            )

        k_b64u, kid = fxa.unwrap_sync_key(resp["keys_jwe"], flow)
        enc_key, hmac_key = key_bundle_from_master_b64u(k_b64u)

        self.session = SyncSession(
            mail=mail,
            access_token=resp["access_token"],
            refresh_token=resp["refresh_token"],
            expires_at=time.time() + float(resp.get("expires_in", 3600)),
            sync_enc_key=enc_key,
            sync_hmac_key=hmac_key,
            key_id=kid,
            token_server=(token_server or self._token_server_override
                          or DEFAULT_TOKEN_SERVER),
        )
        self.client = SyncClient(self.session, self.session_path,
                                 token_server_url=self.session.token_server)
        self.session.save(self.session_path)

        # prime the bulk keys and probe the account right away
        try:
            self.client._fetch_crypto_keys()
            print(f"OK - logged in ({len(self.session.bulk_keys) - 1} collections keyed), "
                  f"session saved to {self.session_path}")
        except StorageError as exc:
            print(f"WARN: session saved, but crypto/keys failed: {exc}")
            print(f"      (keyID={kid} - try re-running login)")

    def disconnect(self) -> None:
        """Log out on the FxA side (destroy tokens) and remove the local session."""
        if self.session:
            try:
                import requests
                requests.post(fxa.FXA_TOKEN_URL.replace("/token", "/destroy"),
                              json={"token": self.session.refresh_token},
                              timeout=30)
            except Exception:
                pass
        import os
        if os.path.isfile(self.session_path):
            os.remove(self.session_path)
        self.session = None
        self.client = None

    # ================================================================== storage

    def _c(self) -> SyncClient:
        return self.connect().client

    def collections(self, counts: bool = False, usage: bool = False) -> dict:
        c = self._c()
        if counts:
            return c.get_collection_counts()
        if usage:
            info = c.get_collection_info()
            quota = None
            try:
                quota = c.get_quota()
            except StorageError:
                pass
            return {"collections": info, "quota": quota}
        return c.get_collection_info()

    def quota(self) -> tuple[float, Optional[float]]:
        return self._c().get_quota()

    def list_records(self, collection: str, **kwargs) -> list[dict]:
        return self._c().list_records(collection, **kwargs)

    def get_record(self, collection: str, record_id: str, decode: bool = True) -> dict:
        return self._c().get_record(collection, record_id, decode=decode)

    def put_record(self, collection: str, record_id: str, data: dict, **kwargs) -> dict:
        return self._c().put_record(collection, record_id, data, **kwargs)

    def delete_record(self, collection: str, record_id: str) -> None:
        self._c().delete_record(collection, record_id)

    # =============================================================== convenience

    def tabs(self) -> list[dict]:
        """All open tabs from all devices, flattened."""
        out = []
        for record in self._c().list_records("tabs"):
            if "payload" not in record:
                continue
            try:
                data = self._c().decrypt_record(record, "tabs")
            except (InvalidTag, ValueError, KeyError):
                continue
            if data.get("deleted") or not isinstance(data.get("tabs"), list):
                continue
            for idx, tab in enumerate(data["tabs"]):
                history = tab.get("urlHistory") or []
                out.append({
                    "client_id": data.get("id"),
                    "client_name": data.get("clientName"),
                    "index": idx,
                    "title": tab.get("title", ""),
                    "url": history[-1] if history else "",
                    "urlHistory": history,
                    "icon": tab.get("icon", ""),
                    "lastUsed_unix": tab.get("lastUsed", 0),
                    "lastUsed": datetime_str(tab.get("lastUsed", 0)),
                })
        return out

    def bookmarks(self, include_deleted: bool = False) -> list[dict]:
        """All bookmark records (folders/bookmarks/queries/livemarks), decoded.
        Reconstruct the tree by joining on parentid/children."""
        out = []
        for record in self._c().list_records("bookmarks"):
            if "payload" not in record:
                continue
            try:
                data = self._c().decrypt_record(record, "bookmarks")
            except (InvalidTag, ValueError, KeyError):
                continue
            if data.get("deleted") and not include_deleted:
                continue
            data.setdefault("id", record.get("id"))
            data["_modified"] = record.get("modified")
            out.append(data)
        return out

    def passwords(self, show_passwords: bool = False) -> list[dict]:
        """All saved logins. By default the 'password' field is stripped."""
        out = []
        for record in self._c().list_records("passwords"):
            if "payload" not in record:
                continue
            try:
                data = self._c().decrypt_record(record, "passwords")
            except (InvalidTag, ValueError, KeyError):
                continue
            if data.get("deleted"):
                continue
            if not show_passwords:
                data["password"] = "********"
            out.append(data)
        return out

    def history(self, limit: Optional[int] = None, **kwargs) -> list[dict]:
        return self._c().list_records("history", limit=limit, **kwargs)

    def raw(self, collection: str):
        """Yield (record_id, decoded_payload_dict) for every record in a collection."""
        for record in self._c().list_records(collection):
            if "payload" not in record:
                continue
            try:
                data = self._c().decrypt_record(record, collection)
            except (InvalidTag, ValueError, KeyError):
                data = None
            yield record.get("id"), data


# --------------------------------------------------------------------- helpers

def datetime_str(ts: float | int) -> str:
    if not ts:
        return ""
    if ts > 1e11:  # milliseconds (bookmark timestamps are ms)
        ts = ts / 1000.0
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def fxa_secrets_state() -> str:
    import base64
    import secrets
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")