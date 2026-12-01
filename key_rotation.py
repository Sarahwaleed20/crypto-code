import os
import hashlib
import hmac

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def rotate_key(old_key, salt, counter):
    """Derive a new 32-byte AES key from the previous key."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"LegacyBank-Key-Rotation-" + str(counter).encode("ascii")
    ).derive(old_key)


def fingerprint(key):
    """Return a short, non-secret identifier for audit logs."""
    return hashlib.sha256(key).hexdigest()[:16].upper()


def generate_salt():
    return os.urandom(16)


def rotation_authentication(old_key, salt, counter):
    """Authenticate the rotation instruction using the current session key."""
    message = b"ROTATE" + counter.to_bytes(4, "big") + salt
    return hmac.new(old_key, message, hashlib.sha256).digest()


def verify_rotation(old_key, salt, counter, received_mac):
    expected = rotation_authentication(old_key, salt, counter)
    return hmac.compare_digest(expected, received_mac)
