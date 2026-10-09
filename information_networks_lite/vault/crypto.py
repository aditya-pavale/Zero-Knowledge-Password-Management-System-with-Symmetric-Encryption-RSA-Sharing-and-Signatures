"""Server-side checks on client-made crypto. The server never encrypts or decrypts anything:
it only validates formats and verifies RSA-PSS signatures on shares."""
import base64
import binascii
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ENVELOPE = re.compile(r"^v1\.([A-Za-z0-9+/=]+)\.([A-Za-z0-9+/=]+)$")  # "v1.<iv>.<ciphertext+tag>"


def b64(value, *, exact=None, min_len=0, max_len=1 << 20):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise ValueError("not valid base64") from None
    if (exact is not None and len(raw) != exact) or not min_len <= len(raw) <= max_len:
        raise ValueError("wrong length")
    return raw


def check_envelope(value):
    m = ENVELOPE.match(value) if isinstance(value, str) and len(value) < 16384 else None
    if not m:
        raise ValueError("not a valid encrypted envelope")
    b64(m.group(1), exact=12)
    b64(m.group(2), min_len=17)


def rsa_public_key(value):
    try:
        key = serialization.load_der_public_key(b64(value, min_len=200, max_len=2048))
    except (ValueError, TypeError):
        raise ValueError("not a valid public key") from None
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("need an RSA key of at least 2048 bits")
    return key


def fingerprint(public_key_b64):
    digest = hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def signing_message(sender, recipient, iv, ciphertext, wrapped_key):
    """Must match shareSigningMessage() in frontend/static/js/crypto.js."""
    return "|".join(["vault-share-v1", sender, recipient, iv, ciphertext, wrapped_key]).encode()


def item_signing_message(user_id, uid, version, iv, ciphertext):
    """Must match itemSigningMessage() in frontend/static/js/crypto.js."""
    return "|".join(["vault-item-v1", str(user_id), uid, str(version), iv, ciphertext]).encode()


def manifest_message(user_id, seq, entries):
    """Signed list of every item the user owns: "vault-manifest-v1|<user>|<seq>|uid:ver,uid:ver,...".
    Must match manifestMessage() in frontend/static/js/crypto.js."""
    listing = ",".join(f"{uid}:{version}" for uid, version in sorted(entries))
    return f"vault-manifest-v1|{user_id}|{seq}|{listing}".encode()


def verify_signature(public_key_b64, signature_b64, message):
    try:
        rsa_public_key(public_key_b64).verify(
            b64(signature_b64, min_len=128, max_len=1024), message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True
