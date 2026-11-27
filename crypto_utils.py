import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


AAD = b"LegacyBank-Milestone3-Transaction"


def generate_dh_keys():

    private_key = x25519.X25519PrivateKey.generate()

    public_key = private_key.public_key()

    return private_key, public_key


def public_key_to_bytes(public_key):

    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


def bytes_to_public_key(public_key_bytes):

    return x25519.X25519PublicKey.from_public_bytes(
        public_key_bytes
    )


def calculate_shared_secret(private_key, received_public_key):

    shared_secret = private_key.exchange(received_public_key)

    return shared_secret


def derive_aes_key(shared_secret):

    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"LegacyBank-AES-Key"
    ).derive(shared_secret)

    return aes_key


def encrypt_message(message, aes_key):

    plaintext = message.encode("utf-8")

    nonce = os.urandom(12)

    aes = AESGCM(aes_key)

    ciphertext = aes.encrypt(nonce, plaintext, AAD)

    return nonce, ciphertext


def decrypt_message(nonce, ciphertext, aes_key):

    aes = AESGCM(aes_key)

    plaintext = aes.decrypt(nonce, ciphertext, AAD)

    return plaintext.decode("utf-8")