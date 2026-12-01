import os
import hashlib

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def rotate_key(old_key, salt, counter):

    new_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"LegacyBank-Key-Rotation-" + str(counter).encode()
    ).derive(old_key)

    return new_key


def fingerprint(key):

    return hashlib.sha256(key).hexdigest()[:16]


def generate_salt():

    return os.urandom(16)