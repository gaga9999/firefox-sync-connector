"""Persisted connector session: OAuth tokens + sync root key material."""

from __future__ import annotations

import json
import os
import time
from typing import Optional

DEFAULT_SESSION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "session.json")
DEFAULT_TOKEN_SERVER = "https://token.services.mozilla.com"


class SyncSession:
    def __init__(self, mail: Optional[str], access_token: str, refresh_token: str,
                 expires_at: float, sync_enc_key: bytes, sync_hmac_key: bytes, key_id: str,
                 bulk_keys: Optional[dict[str, tuple[bytes, bytes]]] = None,
                 token_server: str = DEFAULT_TOKEN_SERVER):
        self.mail = mail
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.expires_at = expires_at
        self.sync_enc_key = sync_enc_key
        self.sync_hmac_key = sync_hmac_key
        self.key_id = key_id
        self.bulk_keys: dict[str, tuple[bytes, bytes]] = bulk_keys or {}
        self.token_server = (token_server or DEFAULT_TOKEN_SERVER).rstrip("/")

    # ------------------------------------------------------------- lifecycle

    @property
    def expires_in(self) -> float:
        return self.expires_at - time.time()

    def expired(self) -> bool:
        # refresh 15 minutes before expiry, like ffsclient
        return self.expires_in < 15 * 60

    # ------------------------------------------------------------------- I/O

    def save(self, path: str = DEFAULT_SESSION_FILE) -> None:
        data = {
            "mail": self.mail,
            "accessToken": self.access_token,
            "refreshToken": self.refresh_token,
            "expiresAt": self.expires_at,
            "keyID": self.key_id,
            "tokenServer": self.token_server,
            "syncKey": {
                "enc": self.sync_enc_key.hex(),
                "hmac": self.sync_hmac_key.hex(),
            },
            "bulkKeys": {
                coll: [enc.hex(), hmac_.hex()]
                for coll, (enc, hmac_) in self.bulk_keys.items()
            },
        }
        path = os.path.abspath(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=2)

    @classmethod
    def load(cls, path: str = DEFAULT_SESSION_FILE) -> "SyncSession":
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        bulk = {
            coll: (bytes.fromhex(pair[0]), bytes.fromhex(pair[1]))
            for coll, pair in data.get("bulkKeys", {}).items()
        }
        return cls(
            mail=data.get("mail"),
            access_token=data["accessToken"],
            refresh_token=data["refreshToken"],
            expires_at=data["expiresAt"],
            sync_enc_key=bytes.fromhex(data["syncKey"]["enc"]),
            sync_hmac_key=bytes.fromhex(data["syncKey"]["hmac"]),
            key_id=data["keyID"],
            token_server=data.get("tokenServer", DEFAULT_TOKEN_SERVER),
            bulk_keys=bulk,
        )

    @classmethod
    def exists(cls, path: str = DEFAULT_SESSION_FILE) -> bool:
        return os.path.isfile(os.path.abspath(path))

    @classmethod
    def get(cls, path: str = DEFAULT_SESSION_FILE) -> "SyncSession":
        if not cls.exists(path):
            raise FileNotFoundError(
                f"no session file at {os.path.abspath(path)} - run 'ffsync login' first"
            )
        return cls.load(path)