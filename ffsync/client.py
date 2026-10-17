"""Sync storage client: token server, Hawk requests, records, per-collection crypto."""

from __future__ import annotations

import json
import time
from typing import Any, Optional
from urllib.parse import quote

import requests

from . import fxa, hawk
from .crypto import SyncCryptoError, decrypt_payload, encrypt_payload
from .hawk import calc_hawk_auth
from .session import SyncSession

TOKEN_SERVER_URL = "https://token.services.mozilla.com"
COLLECTION_CRYPTO = "crypto"
RECORD_CRYPTO_KEYS = "keys"

USER_AGENT = "ffsync-python-connector/0.1"
REQUEST_TIMEOUT = 30.0
MAX_RETRIES = 5
RETRY_DELAY_FLOOD = 15.0
RETRY_DELAY_SERVER = 1.0


class StorageError(Exception):
    def __init__(self, message: str, status: int | None = None, body: object = None):
        super().__init__(message)
        self.status = status
        self.body = body


class TokenServerCreds:
    def __init__(self, uid: str, endpoint: str, hawk_id: str, hawk_key: str,
                 hash_algorithm: str, duration: int):
        self.uid = uid
        self.endpoint = endpoint.rstrip("/")
        self.hawk_id = hawk_id
        self.hawk_key = hawk_key
        self.hash_algorithm = hash_algorithm
        self.valid_until = time.time() + duration


class SyncClient:
    """Storage-level client on top of a SyncSession."""

    def __init__(self, session: SyncSession, session_path: str,
                 token_server_url: str = TOKEN_SERVER_URL):
        self.session = session
        self.session_path = session_path
        self.token_server_url = token_server_url.rstrip("/")
        self._creds: Optional[TokenServerCreds] = None

    # ================================================================= FxA OAuth

    def oauth_refresh(self) -> None:
        resp = fxa.refresh_access_token(self.session.refresh_token)
        self.session.access_token = resp["access_token"]
        if resp.get("refresh_token"):
            self.session.refresh_token = resp["refresh_token"]
        self.session.expires_at = time.time() + int(resp.get("expires_in", 3600))
        self.session.save(self.session_path)

    def _fresh_access_token(self) -> str:
        if self.session.expired():
            self.oauth_refresh()
        return self.session.access_token

    # =============================================================== token server

    def token_server_creds(self) -> TokenServerCreds:
        if self._creds and self._creds.valid_until > time.time() + 60:
            return self._creds

        resp = requests.get(
            self.token_server_url + "/1.0/sync/1.5",
            headers={
                "Authorization": "Bearer " + self._fresh_access_token(),
                "X-KeyID": self.session.key_id,
                "User-Agent": USER_AGENT,
            },
            timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code == 401:
            # access token may be stale despite our expiry bookkeeping; refresh once
            self.oauth_refresh()
            resp = requests.get(
                self.token_server_url + "/1.0/sync/1.5",
                headers={
                    "Authorization": "Bearer " + self.session.access_token,
                    "X-KeyID": self.session.key_id,
                    "User-Agent": USER_AGENT,
                },
                timeout=REQUEST_TIMEOUT,
            )
        if resp.status_code != 200:
            raise StorageError(f"token server returned {resp.status_code}", resp.status_code, resp.text)
        data = resp.json()
        # legacy field name is 'hashalg'; tolerate 'hash_algorithm' too
        hashalg = data.get("hashalg") or data.get("hash_algorithm")
        if hashalg != "sha256":
            raise StorageError("unsupported hash algorithm: " + str(hashalg))
        self._creds = TokenServerCreds(
            uid=data["uid"], endpoint=data["api_endpoint"], hawk_id=data["id"],
            hawk_key=data["key"], hash_algorithm=hashalg,
            duration=int(data.get("duration", 3600)),
        )
        return self._creds

    # ========================================================= storage transport

    def _storage_request(self, method: str, relurl: str, body: Optional[dict] = None) -> Any:
        creds = self.token_server_creds()
        url = creds.endpoint + relurl
        str_body = json.dumps(body) if body is not None else ""

        last_exc: Exception | None = None
        for attempt in range(1, MAX_RETRIES + 1):
            auth = calc_hawk_auth(method, url, str_body, "application/json",
                                  creds.hawk_key.encode("ascii"), creds.hawk_id)
            headers = {
                "Authorization": auth,
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
            }
            if str_body:
                headers["Content-Type"] = "application/json"

            resp = requests.request(method, url, data=str_body.encode("utf-8") if str_body else None,
                                    headers=headers, timeout=REQUEST_TIMEOUT)

            if resp.status_code == 401:
                # Hawk credentials or access token went stale - reset and retry once
                self._creds = None
                creds = self.token_server_creds()
                continue

            if resp.status_code in (429, 500, 502, 503) and attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY_FLOOD if resp.status_code == 429 else RETRY_DELAY_SERVER)
                last_exc = StorageError(f"storage API returned {resp.status_code}", resp.status_code)
                continue

            if resp.status_code == 404:
                raise StorageError(f"no such resource: {relurl}", 404,
                                   resp.text[:500] if resp.text else None)
            if resp.status_code == 400:
                raise StorageError(f"storage API 400: {resp.text[:200]}", 400, resp.text)
            if resp.status_code != 200:
                raise StorageError(f"storage API returned {resp.status_code}", resp.status_code, resp.text[:500])
            return resp.json() if resp.text else None

        raise last_exc or StorageError("storage request failed")

    # ================================================================ crypto keys

    def _bulk_keys_for(self, collection: str) -> tuple[bytes, bytes]:
        cached = self.session.bulk_keys.get(collection)
        if cached:
            return cached
        cached = self.session.bulk_keys.get("")
        if cached:
            return cached
        self._fetch_crypto_keys()
        return self.session.bulk_keys.get(collection) or self.session.bulk_keys[""]

    def _fetch_crypto_keys(self) -> None:
        record = self.get_record(COLLECTION_CRYPTO, RECORD_CRYPTO_KEYS, decode=False)
        payload = json.loads(record["payload"])
        try:
            plain = decrypt_payload(payload["ciphertext"], payload["IV"], payload["hmac"],
                                    self.session.sync_enc_key, self.session.sync_hmac_key)
        except SyncCryptoError as exc:
            raise StorageError(
                f"could not decrypt crypto/keys ({exc}); sync root key is likely invalid"
            ) from exc
        keys = json.loads(plain)
        # crypto/keys key bundles are std-b64-encoded, unlike the scoped key k
        bulk = {"": _std_b64_pair(keys["default"])}
        for coll, pair in keys.get("collections", {}).items():
            bulk[coll] = _std_b64_pair(pair)
        self.session.bulk_keys = bulk
        self.session.save(self.session_path)

    # ==================================================================== records

    def get_collection_info(self) -> dict[str, float]:
        return self._storage_request("GET", "/info/collections")

    def get_collection_counts(self) -> dict[str, int]:
        return self._storage_request("GET", "/info/collection_counts")

    def get_quota(self) -> tuple[float, Optional[float]]:
        data = self._storage_request("GET", "/info/quota")
        used = float(data[0]) * 1024
        total = float(data[1]) * 1024 if data[1] is not None else None
        return used, total

    def meta(self) -> dict:
        return self._storage_request("GET", "/info/meta")

    def list_records(self, collection: str, *, after: Optional[float] = None,
                     sort: Optional[str] = None, id_only: bool = False,
                     limit: Optional[int] = None, offset: Optional[int] = None) -> list[dict]:
        params: dict[str, str] = {}
        if after is not None:
            params["newer"] = str(int(after))
        if sort:
            params["sort"] = sort
        if not id_only:
            params["full"] = "true"
        if limit is not None:
            params["limit"] = str(limit)
        if offset is not None:
            params["offset"] = str(offset)
        relurl = "/storage/" + quote(collection, safe="") + encode_params(params)
        data = self._storage_request("GET", relurl)
        if id_only:
            return [{"id": v} for v in data]
        return data

    def get_record(self, collection: str, record_id: str, decode: bool = True) -> dict:
        relurl = f"/storage/{quote(collection, safe='')}/{quote(record_id, safe='')}"
        record = self._storage_request("GET", relurl)
        if decode:
            record["decoded"] = self.decrypt_record(record, collection)
        return record

    def decrypt_record(self, record: dict, collection: str) -> dict:
        payload = json.loads(record["payload"])
        if payload.get("deleted"):
            return {"deleted": True, "id": payload.get("id")}
        plain = decrypt_payload(payload["ciphertext"], payload["IV"], payload["hmac"],
                                *self._bulk_keys_for(collection))
        return json.loads(plain)

    def put_record(self, collection: str, record_id: str, data: dict,
                   sort_index: Optional[int] = None, ttl: Optional[int] = None,
                   create: bool = False, update: bool = False) -> dict:
        if create:
            try:
                self.get_record(collection, record_id, decode=False)
                raise StorageError(f"record {record_id} already exists")
            except StorageError as exc:
                if exc.status != 404:
                    raise
        if update:
            try:
                self.get_record(collection, record_id, decode=False)
            except StorageError as exc:
                if exc.status == 404:
                    raise StorageError(f"record {record_id} does not exist") from exc
                raise

        enc_key, hmac_key = self._bulk_keys_for(collection)
        ciphertext, iv, digest = encrypt_payload(json.dumps(data).encode(), enc_key, hmac_key)
        payload = {"ciphertext": ciphertext, "IV": iv, "hmac": digest}
        bso: dict[str, Any] = {"payload": json.dumps(payload)}
        if sort_index is not None:
            bso["sortindex"] = int(sort_index)
        if ttl is not None:
            bso["ttl"] = int(ttl)
        relurl = f"/storage/{quote(collection, safe='')}/{quote(record_id, safe='')}"
        return self._storage_request("PUT", relurl, bso) or {}

    def delete_record(self, collection: str, record_id: str) -> None:
        relurl = f"/storage/{quote(collection, safe='')}/{quote(record_id, safe='')}"
        self._storage_request("DELETE", relurl)

    def delete_collection(self, collection: str) -> None:
        self._storage_request("DELETE", "/storage/" + quote(collection, safe=""))

    def batch_put(self, collection: str, records: list[dict]) -> None:
        """True batch via the storage batch API endpoint."""
        result = self._storage_request("POST", "/storage/" + quote(collection, safe=""), records)
        return result or []


def _std_b64_pair(pair: list[str]) -> tuple[bytes, bytes]:
    if len(pair) != 2:
        raise StorageError("crypto/keys bundle entry must hold two values")
    import base64
    return base64.b64decode(pair[0]), base64.b64decode(pair[1])


def encode_params(params: dict[str, str]) -> str:
    from urllib.parse import urlencode
    if not params:
        return ""
    return "?" + urlencode(params)