"""
APEX Protocol - Signature Primitives

Thin wrapper around Ed25519 from the ``cryptography`` package.  An actor's
"address" is the lowercase hex encoding of its 32-byte Ed25519 public key, and
all signatures are lowercase hex strings over the exact bytes produced by
``canonical_bytes``.
"""

from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


def generate_keypair() -> Tuple[Ed25519PrivateKey, str]:
    """Generate a private key and its hex-encoded public address."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, public_key_hex(private_key)


def public_key_hex(private_key: Ed25519PrivateKey) -> str:
    """Return the hex public key ("address") for a private key."""
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


def sign(private_key: Ed25519PrivateKey, payload: bytes) -> str:
    """Sign canonical payload bytes, returning a hex signature."""
    return private_key.sign(payload).hex()


def verify(public_key: str, payload: bytes, signature: str) -> bool:
    """Verify a hex signature over payload bytes.

    Never raises: malformed keys or signatures simply fail verification.
    """
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        key.verify(bytes.fromhex(signature), payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
