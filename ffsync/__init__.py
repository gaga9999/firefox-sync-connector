"""
ffsync - Firefox Sync connector (pure Python).

Protocol flow (browser-assisted login, no password handling inside this package):

  1. OAuth: open the Firefox Accounts browser login (PKCE + `keys_jwk` key
     transport), the user logs in inside their browser; the connector captures
     the authorization code and trades it (incl. `keys_jwe`) at the FxA OAuth
     server.
  2. The oldsync scoped key `k` (64 bytes) decrypted out of `keys_jwe` is the
     complete sync root key material (AES key + HMAC key), and its `kid` is
     the token-server `X-KeyID`.
  3. Token server -> Hawk credentials + storage API endpoint.
  4. Storage API: `crypto/keys` -> per-collection bulk keys; all record
     payloads are AES-256-CBC + HMAC-SHA256 encrypted JSON.

Derived from the protocol of github.com/Mikescher/firefox-sync-client (Go),
mozilla/application-services `fxa-client` (Rust, OAuth + scoped keys),
and mozilla/fxa content-server `crypto-relier` (TS, key derivation).
"""

__version__ = "0.1.0"