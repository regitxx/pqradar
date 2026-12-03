# Example auth service mixing legacy RSA/MD5 with comments that should NOT false-positive.
# NOTE: Do NOT flag this comment mentioning RSA-2048, ECDSA, secp256k1, or MD5!

import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa as legacy_rsa


def create_service_key():
    """Docstring mentioning RSA, Ed25519, and Diffie-Hellman should be ignored by AST lexer."""
    print("Checking RSA-2048 and ECDSA readiness...")
    return legacy_rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )


def issue_token(payload: dict, private_key: str) -> str:
    return jwt.encode(payload, private_key, algorithm="RS256")


def legacy_checksum(raw: bytes) -> str:
    return hashlib.md5(raw).hexdigest()
