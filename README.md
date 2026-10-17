# firefox-sync-connector

Pure-Python Firefox Sync connector (no browser extension, no compiled client).
Login happens once **in your own browser window** — the connector never sees
your password, and the Fastly anti-bot challenge is a non-issue because a real
browser does the login.

## Setup

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Login (once)

```powershell
.venv\Scripts\python.exe -m ffsync login
```

Self-hosted sync server (e.g. a NAS running Mozilla's syncstorage-rs, like the
SynoCommunity `ffsync` package) uses the same FxA login - just point the token
server at it once at login time:

```powershell
.venv\Scripts\python.exe -m ffsync --token-server https://<nas>:8132 login
```

1. A browser window opens on the Firefox Accounts login page.
2. You log in there (password / 2FA — everything happens inside the browser).
3. FxA redirects to its `oauth/success/...` page; the **code is in the URL bar**.
4. Paste that URL (or just the `code=` value) back into the connector.

The session (OAuth access+refresh token, sync root key, key-ID) is saved to
`session.json` in this directory. It is refreshed automatically afterwards —
no further logins unless you revoke the token in your account settings.

## Read data

```powershell
.venv\Scripts\python.exe -m ffsync status          # session state
.venv\Scripts\python.exe -m ffsync collections     # which collections exist
.venv\Scripts\python.exe -m ffsync tabs            # open tabs from all devices
.venv\Scripts\python.exe -m ffsync bookmarks       # bookmarks as JSON
.venv\Scripts\python.exe -m ffsync passwords       # saved logins (no secrets by default)
.venv\Scripts\python.exe -m ffsync passwords --show-passwords --tsv
.venv\Scripts\python.exe -m ffsync list <collection>       # any collection, decoded
.venv\Scripts\python.exe -m ffsync get <collection> <id>
.venv\Scripts\python.exe -m ffsync quota
.venv\Scripts\python.exe -m ffsync logout                  # revoke + delete session
```

## Use from Python

```python
from ffsync.connector import FSyncConnector

conn = FSyncConnector()
conn.connect()                       # uses existing session

for tab in conn.tabs():
    print(tab["client_name"], tab["title"], tab["url"])

for b in conn.bookmarks():
    print(b["type"], b["title"], b.get("bmkUri"))

raw = conn.list_records("history", limit=50, sort="newest")
rec = conn.get_record("bookmarks", "<record-id>")
put = conn.put_record("bookmarks", "<new-id>", {...}, create=True)
conn.delete_record("bookmarks", "<id>")
```

## Write-side note

`put_record` writes correctly encrypted records. There is **no schema merge**
like Firefox itself does for bookmarks — writing into schema-managed
collections (`bookmarks`, `history`, `forms`, `passwords`, `tabs`) can produce
records Firefox doesn't expect; prefer raw collections or read-mostly use.

## Security notes

- `session.json` contains the full sync key material + a long-lived OAuth
  refresh token. Treat it like your password. It is written with mode 600 and
  git-ignored.
- The scoped key transport means this session can read **and write** every sync
  collection until logged out (`ffsync logout` revokes + deletes it).

## Tests

```powershell
.venv\Scripts\python.exe tests\test_crypto.py
```

Offline validation of the `keys_jwe` JWE decryption against the official
 mozilla/application-services test vector, plus payload AES/HMAC round-trips.

## References (cloned in `_reference/`)

- `Mikescher/firefox-sync-client` — Go client; storage/Hawk/payload scheme.
- `mozilla/application-services` (`fxa-client`, `support/jwcrypto`) — OAuth,
  scoped-key transport, the exact ECDH-ES/A256GCM KDF variant.
- `mozilla/fxa` (`crypto-relier`) — oldsync scoped key = HKDF(kB, oldsync, 64)
  and the key-ID format used for the token server.