"""Offline crypto validation, no network.

1. JWE (ECDH-ES + A256GCM) decryption against the official test vector from
   mozilla/application-services components/fxa-client/src/internal/scoped_keys.rs.
2. Record payload encrypt/decrypt round-trip (AES-256-CBC + HMAC, ffsclient scheme).
"""

import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import base64

from cryptography.hazmat.primitives.asymmetric import ec

from ffsync import crypto


def b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_jwe_vector():
    # private key from the Rust test
    d = b64u("UayD4kn_4QHvLvLLSSaANfDUp9AcQndQu_TohQKoyn8")
    x = b64u("ARvGIPJ5eIFdp6YTM-INVDqwfun2R9FfCUvXbH7QCIU")
    y = b64u("hk8gP0Po8nBh-WSiTsvsyesC5c1L6fGOEVuX8FHsvTs")

    numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
    ).public_key()
    priv = ec.derive_private_key(int.from_bytes(d, "big"), ec.SECP256R1())
    pub_point = numbers.public_numbers()
    assert priv.public_key().public_numbers().x == pub_point.x, "test keypair mismatch"
    assert priv.public_key().public_numbers().y == pub_point.y, "test keypair mismatch"

    jwe = ("eyJhbGciOiJFQ0RILUVTIiwia2lkIjoiNFBKTTl5dGVGeUtsb21ILWd2UUtyWGZ0a0N3ak9HNHRfTmpYVXhLM1VqSSIs"
           "ImVwayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IlB3eG9Na1RjSVZ2TFlKWU4wM2R0Y3o2TEJrR0FHaU1hZWl"
           "NQ3lTZXEzb2MiLCJ5IjoiLUYtTllRRDZwNUdSQ2ZoYm1hN3NvNkhxdExhVlNub012S0pFcjFBeWlaSSJ9LCJlbmMiOiJBMjU"
           "2R0NNIn0..b9FPhjjpmAmo_rP8.ur9jTry21Y2trvtcanSFmAtiRfF6s6qqyg6ruRal7PCwa7PxDzAuMN6DZW5BiK8UREOH"
           "08-FyRcIgdDOm5Zq8KwVAn56PGfcH30aNDGQNkA_mpfjx5Tj2z8kI6ryLWew4PGZb-PsL1g-_eyXhktq7dAhetjNYttKwSR"
           "EWQFokv7N3nJGpukBqnwL1ost-MjDXlINZLVJKAiMHDcu-q7Epitwid2c2JVGOSCJjbZ4-zbxVmZ4o9xhFb2lbvdiaMygH6"
           "bPlrjEK99uT6XKtaIZmyDwftbD6G3x4On-CqA2TNL6ILRaJMtmyX--ctL0IrngUIHg_F0Wz94v.zBD8NACkUcZTPLH0tceGnA")

    expected = ('{"https://identity.mozilla.com/apps/oldsync":'
                '{"kty":"oct","scope":"https://identity.mozilla.com/apps/oldsync",'
                '"k":"8ek1VNk4sjrNP0DhGC4crzQtwmpoR64zHuFMHb4Tw-exR70Z2SSIfMSrJDTLEZid'
                '9lD05-hbA3n2Q4Esjlu1tA","kid":"1526414944666-zgTjf5oXmPmBjxwXWFsDWg"}}')

    plain = crypto.decrypt_jwe_ecdh_es(jwe, priv).decode()
    assert plain == expected, \
        f"JWE vector mismatch:\n got: {plain!r}\nwant: {expected!r}"
    print("[ok] JWE test vector (ECDH-ES + A256GCM)")


def test_payload_roundtrip():
    enc = secrets.token_bytes(32)
    mac = secrets.token_bytes(32)

    for sample in [b'{"hello": "world"}', b"a", b"", "ünicode-β-€".encode()]:
        ct_b64, iv_b64, hmac_hex = crypto.encrypt_payload(sample, enc, mac)
        plain = crypto.decrypt_payload(ct_b64, iv_b64, hmac_hex, enc, mac)
        assert plain == sample, f"roundtrip failed for {sample!r}"

    # hmac over the b64 text must catch key mismatches
    try:
        crypto.decrypt_payload(*crypto.encrypt_payload(b"x", enc, mac)[:3], enc, secrets.token_bytes(32))
    except crypto.SyncCryptoError:
        pass
    else:
        raise AssertionError("wrong HMAC key accepted")
    print("[ok] record payload AES-CBC+HMAC roundtrip")


def test_scoped_key_split():
    k = "8ek1VNk4sjrNP0DhGC4crzQtwmpoR64zHuFMHb4Tw-exR70Z2SSIfMSrJDTLEZid9lD05-hbA3n2Q4Esjlu1tA"
    enc, mac = crypto.key_bundle_from_master_b64u(k)
    assert len(enc) == 32 and len(mac) == 32
    print("[ok] scoped key k -> (enc32, hmac32) split")


if __name__ == "__main__":
    test_jwe_vector()
    test_payload_roundtrip()
    test_scoped_key_split()
    print("\nAll offline crypto tests passed.")