"""
dns_crypto.py
=============
Cryptographic core for the DNS Security Simulation (DNSSEC-style demo).

This module is intentionally self-contained: the server, the client, and the
offline test harness all import from here so that the *exact same* canonical
representation, signing scheme, and validation logic are used on both sides.

Scheme
------
* Keys        : RSA 2048-bit (public_exponent 65537)
* Digest      : SHA-256
* Signature   : RSA-PSS (MGF1/SHA-256, max salt length) over a prehashed digest
* Key id      : SHA-256 fingerprint (hex) of the DER SubjectPublicKeyInfo

Canonical record format (documented, deterministic). Every field that the
signature protects is concatenated with "|" in this fixed order:

    v1|<name>|<record_type>|<rdata>|<key_id>|<inception>|<expiration>

  - name        : lower-cased, stripped  (e.g. "www.example.com")
  - record_type : upper-cased, stripped  (e.g. "A")
  - rdata       : stripped               (e.g. "192.168.1.10")
  - key_id      : public-key fingerprint (ties the signature to a specific key)
  - inception   : signature valid-from, UNIX seconds (int)
  - expiration  : signature valid-until, UNIX seconds (int)

The signature therefore covers the record contents, the signing key identity,
and the validity window. Any change to any of these fields makes verification
fail. "v1" is a format version tag so the scheme can evolve safely.

Fields that are NOT signed (routing / processing only): type, transaction_id,
nonce, ttl, status, and the transported public_key PEM. These are checked by
the client in other ways (txid/nonce matching, fingerprint-vs-trust-anchor).
"""

import time
import base64
import hashlib
import binascii

from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

# Canonical-format version tag (bump if the field layout ever changes).
CANON_VERSION = "v1"

# RSA-PSS parameters, shared by signer and verifier.
_PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


# --------------------------------------------------------------------------- #
# Key management
# --------------------------------------------------------------------------- #
def generate_keypair(path_prefix: str, password: bytes):
    """Create an RSA-2048 key pair and save both halves as PEM files.

    Writes <prefix>_private.pem (PKCS8, password-encrypted) and
    <prefix>_public.pem (SubjectPublicKeyInfo). Returns (private, public).
    The private key is written encrypted and must never leave the server.
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(f"{path_prefix}_private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password),
        ))
    with open(f"{path_prefix}_public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    return private_key, public_key


def load_private_key(path: str, password: bytes):
    """Load a password-encrypted PEM private key."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=password)


def load_public_key(path: str):
    """Load a PEM public key from a file."""
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def public_key_to_pem(public_key) -> str:
    """Serialize a public key to a PEM string (safe to transmit)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def load_public_key_from_pem(pem_str: str):
    """Parse a PEM public-key string back into a key object."""
    return serialization.load_pem_public_key(pem_str.encode())


def public_key_fingerprint(public_key) -> str:
    """SHA-256 fingerprint (hex) of the DER SubjectPublicKeyInfo.

    This is the key identifier / trust-anchor value. The client is configured
    with the expected fingerprint and rejects any key that does not match it.
    """
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


# --------------------------------------------------------------------------- #
# Canonical record + signing
# --------------------------------------------------------------------------- #
def canonical_record(name: str, record_type: str, rdata: str,
                     key_id: str, inception, expiration) -> str:
    """Build the deterministic canonical string that gets signed/verified."""
    return "|".join([
        CANON_VERSION,
        name.strip().lower(),
        record_type.strip().upper(),
        rdata.strip(),
        key_id,
        str(int(inception)),
        str(int(expiration)),
    ])


def sign_canonical(private_key, canonical: str) -> str:
    """Sign the canonical string; return a base64 signature.

    SHA-256 is computed explicitly and signed with Prehashed, matching the
    pattern used in the course's secure_message.py sample.
    """
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    signature = private_key.sign(digest, _PSS, utils.Prehashed(hashes.SHA256()))
    return base64.b64encode(signature).decode()


def verify_canonical(public_key, canonical: str, signature_b64: str) -> bool:
    """Verify a base64 signature over the canonical string. Never raises."""
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        digest = hashlib.sha256(canonical.encode("utf-8")).digest()
        public_key.verify(signature, digest, _PSS, utils.Prehashed(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


def build_signed_answer(private_key, public_key, name: str, record_type: str,
                        rdata: str, ttl: int = 300, valid_seconds: int = 300,
                        inception=None) -> dict:
    """Produce the signed answer portion of a DNS response.

    `inception` may be forced (e.g. into the past) to create a deliberately
    stale/expired record for testing. Returns a dict of the answer fields.
    """
    key_id = public_key_fingerprint(public_key)
    if inception is None:
        inception = int(time.time())
    expiration = int(inception) + int(valid_seconds)
    canonical = canonical_record(name, record_type, rdata, key_id, inception, expiration)
    signature = sign_canonical(private_key, canonical)
    return {
        "name": name,
        "record_type": record_type,
        "address": rdata,
        "ttl": ttl,
        "key_id": key_id,
        "public_key": public_key_to_pem(public_key),
        "inception": int(inception),
        "expiration": int(expiration),
        "signature": signature,
    }


# --------------------------------------------------------------------------- #
# Client-side validation (security core)
# --------------------------------------------------------------------------- #
def validate_response(response: dict, trusted_fingerprint: str,
                      expected_name: str, expected_type: str,
                      query_txid: str, query_nonce: str, now=None):
    """Validate a DNS_RESPONSE. Returns (ok: bool, reason: str).

    Checks run in order and the first failure wins. `ok` is True ONLY if every
    check passes; callers must refuse the address on any failure.

    Order:
      0. status is SUCCESS and all required fields are present
      1. transaction_id and nonce match the outstanding query (anti-replay)
      2. the echoed question (name, record_type) matches what we asked
      3. trust anchor: fingerprint of the delivered key == configured anchor
      4. key_id field is consistent with that fingerprint
      5. validity window: inception <= now <= expiration (stale detection)
      6. signature verifies over the reconstructed canonical record
    """
    if now is None:
        now = int(time.time())

    required = ("name", "record_type", "address", "key_id", "public_key",
                "inception", "expiration", "signature", "transaction_id", "nonce")

    # 0. shape / status
    if response.get("status") != "SUCCESS":
        return False, f"server status is {response.get('status')!r}, not SUCCESS"
    for field in required:
        if field not in response:
            return False, f"response is missing required field: {field}"

    # 1. transaction id / nonce (routing + anti-replay; these are NOT signed)
    if response["transaction_id"] != query_txid:
        return False, "transaction_id does not match the query (misroute or replay)"
    if response["nonce"] != query_nonce:
        return False, "nonce does not match the query (possible replay)"

    # 2. question echoed back correctly
    if response["name"].strip().lower() != expected_name.strip().lower():
        return False, "answer name does not match the queried name"
    if response["record_type"].strip().upper() != expected_type.strip().upper():
        return False, "answer record_type does not match the queried type"

    # 3. trust anchor: the delivered key must hash to the fingerprint we trust
    try:
        delivered_pub = load_public_key_from_pem(response["public_key"])
    except (ValueError, TypeError):
        return False, "public_key in response could not be parsed"
    delivered_fp = public_key_fingerprint(delivered_pub)
    if delivered_fp != trusted_fingerprint:
        return False, "public key does not match trust anchor (key substitution)"

    # 4. key_id must be consistent with the delivered key
    if response["key_id"] != delivered_fp:
        return False, "key_id does not match the delivered public key fingerprint"

    # 5. validity period (stale / not-yet-valid)
    try:
        inception = int(response["inception"])
        expiration = int(response["expiration"])
    except (ValueError, TypeError):
        return False, "validity timestamps are not valid integers"
    if now < inception:
        return False, "signature is not yet valid (inception is in the future)"
    if now > expiration:
        return False, "signature has expired (stale response)"

    # 6. signature over the reconstructed canonical record
    canonical = canonical_record(
        response["name"], response["record_type"], response["address"],
        response["key_id"], inception, expiration,
    )
    if not verify_canonical(delivered_pub, canonical, response["signature"]):
        return False, "signature verification failed (tampered record or wrong key)"

    return True, "OK"
