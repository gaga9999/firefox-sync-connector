"""Low-level crypto for Firefox Sync: payload AES/HMAC, key bundles, JWE decryption."""

from __future__ import annotations

import base64
import hashlib
import hmac as hmac_mod
import secrets
from typing import Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SYNC_NAMESPACES = "identity.mozilla.com/picl/v1/"
OLDSYNC_INFO = SYNC_NAMESPACES + "oldsync"

AES_BLOCK = 16


class SyncCryptoError(Exception):
    pass


# ---------------------------------------------------------------- b64 helpers

def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64_decode(data: str) -> bytes:
    return base64.b64decode(data)


# ---------------------------------------------------------------------- HKDF

def hkdf_bytes(secret: bytes, info: str, size: int) -> bytes:
    kdf = HKDF(
        algorithm=hashes.SHA256(),
        length=size,
        salt=b"",
        info=info.encode("utf-8"),
    )
    return kdf.derive(secret)


# ---------------------------------------------------------------- key bundle

def key_bundle_from_master_b64u(k_b64u: str) -> Tuple[bytes, bytes]:
    """The oldsync scoped key `k` (b64url, 64 bytes) is the complete key bundle:
    first 32 bytes = AES encryption key, last 32 bytes = HMAC key."""
    key = b64u_decode(k_b64u)
    if len(key) != 64:
        raise SyncCryptoError(f"sync key has {len(key)} bytes, expected 64")
    return key[:32], key[32:]


# ------------------------------------------------------------- record payload

def decrypt_payload(ciphertext_b64: str, iv_b64: str, hmac_hex: str,
                    enc_key: bytes, hmac_key: bytes) -> bytes:
    """Verify + decrypt one record payload (AES-256-CBC, HMAC over the b64 ciphertext)."""
    try:
        hmac_val = hmac_mod.new(hmac_key, ciphertext_b64.encode("ascii"), hashlib.sha256).digest()
    except ValueError as exc:  # non-ascii b64
        raise SyncCryptoError(f"invalid ciphertext encoding: {exc}") from exc
    if not hmac_mod.compare_digest(hmac_val, bytes.fromhex(hmac_hex)):
        raise SyncCryptoError("payload HMAC mismatch (wrong key?)")

    ciphertext = b64_decode(ciphertext_b64)
    iv = b64_decode(iv_b64)
    if len(ciphertext) % AES_BLOCK != 0:
        raise SyncCryptoError("ciphertext is not block-aligned")

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # PKCS#7 unpad, tolerant of records that claim no padding
    if 0 < plaintext[-1] <= AES_BLOCK and plaintext.endswith(bytes([plaintext[-1]]) * plaintext[-1]):
        plaintext = plaintext[:-plaintext[-1]]
    return plaintext


def encrypt_payload(plaintext: bytes, enc_key: bytes, hmac_key: bytes
                    ) -> Tuple[str, str, str]:
    """Encrypt a record payload; returns (ciphertext_b64, iv_b64, hmac_hex)."""
    iv = secrets.token_bytes(AES_BLOCK)
    pad = AES_BLOCK - len(plaintext) % AES_BLOCK
    padded = plaintext + bytes([pad]) * pad

    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    ciphertext_b64 = b64_encode(ciphertext)

    digest = hmac_mod.new(hmac_key, ciphertext_b64.encode("ascii"), hashlib.sha256).digest()
    return ciphertext_b64, b64_encode(iv), digest.hex()


# --------------------------------------------------------- JWE (ECDH-ES/ESKW)

def _concat_kdf(z: bytes, alg_id: bytes, apu: bytes, apv: bytes, length: int) -> bytes:
    """KDF used by Firefox Accounts' jwcrypto (see application-services
    components/support/jwcrypto/src/ec.rs): a single SHA-256 round over
        counter(1, BE32) || Z || len(alg)+alg || len(apu)+apu || len(apv)+apv || keylen_bits(BE32)
    (older JOSE variant - counter prefix + explicit bit length, not RFC 7518's
    iterative counter-suffix form)."""
    if length != 32:
        raise SyncCryptoError("ffs KDF only supports 32-byte output (A256GCM)")

    def enc(x: bytes) -> bytes:
        return len(x).to_bytes(4, "big") + x

    data = (
        (1).to_bytes(4, "big")
        + z
        + enc(alg_id)
        + enc(apu)
        + enc(apv)
        + (256).to_bytes(4, "big")
    )
    return hashlib.sha256(data).digest()


def decrypt_jwe_ecdh_es(jwe: str, private_key: ec.EllipticCurvePrivateKey,
                        key_bytes: int = 32) -> bytes:
    """Decrypt a compact-serialization JWE with alg=ECDH-ES, enc=A256GCM."""
    parts = jwe.split(".")
    if len(parts) != 5:
        raise SyncCryptoError(f"JWE has {len(parts)} parts, expected 5")
    header_b64, _, iv_b64, ct_b64, tag_b64 = parts

    import json
    header = json.loads(b64u_decode(header_b64))
    if header.get("alg") != "ECDH-ES" or header.get("enc") != "A256GCM":
        raise SyncCryptoError(f"unsupported JWE alg/enc: {header.get('alg')}/{header.get('enc')}")

    epk = header["epk"]
    epk_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), b"\x04" + b64u_decode(epk["x"]) + b64u_decode(epk["y"])
    )
    z = private_key.exchange(ec.ECDH(), epk_pub)

    cek = _concat_kdf(
        z,
        # fxa-jwcrypto uses the *enc* algorithm id here, not alg (ec.rs: algorithm_id())
        header["enc"].encode("ascii"),
        b64u_decode(header["apu"]) if header.get("apu") else b"",
        b64u_decode(header["apv"]) if header.get("apv") else b"",
        key_bytes,
    )

    aad = header_b64.encode("ascii")
    iv = b64u_decode(iv_b64)
    try:
        return AESGCM(cek).decrypt(iv, b64u_decode(ct_b64) + b64u_decode(tag_b64), aad)
    except InvalidTag as exc:
        raise SyncCryptoError("JWE GCM tag check failed (wrong ephemeral key?)") from exc


def generate_keys_jwk() -> Tuple[ec.EllipticCurvePrivateKey, str]:
    """Ephemeral P-256 keypair -> ('keys_jwk' param value, private key)."""
    import json

    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64u_encode(pub.x.to_bytes(32, "big")),
           "y": b64u_encode(pub.y.to_bytes(32, "big"))}
    return priv, b64u_encode(json.dumps(jwk, separators=(",", ":")).encode())