import socket
import base64
import os
from pathlib import Path
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import send_packet, recv_packet
from key_rotation import (
    rotate_key, fingerprint, generate_salt, rotation_authentication
)

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 5000
AAD = b"LegacyBank-Milestone4-Transaction-v1"
TRANSACTIONS_TO_SEND = 11
ROTATE_EVERY = 5

def b64(data):
    return base64.b64encode(data).decode("ascii")

def unb64(value):
    return base64.b64decode(value.encode("ascii"))

def derive_session_key(shared_secret):
    return hashes.Hash(hashes.SHA256())

def verify_server_certificate(cert, ca_cert):
    now = datetime.now(timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise ValueError("Server certificate is expired or not yet valid")

    ca_cert.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm
    )

    if cert.issuer != ca_cert.subject:
        raise ValueError("Server certificate issuer is not the trusted CA")

    common_names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if not common_names or common_names[0].value != "LegacyBankServer":
        raise ValueError("Unexpected server identity")


def main():
    client_private_key = serialization.load_pem_private_key(
        (HERE / "client_private.pem").read_bytes(), password=None
    )
    ca_cert = x509.load_pem_x509_certificate((HERE / "ca_cert.pem").read_bytes())
    dh_parameters = serialization.load_pem_parameters(
        (HERE / "dh_parameters.pem").read_bytes()
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.connect((HOST, PORT))
        print("Connected to Legacy Bank server.")

        handshake = recv_packet(client)
        server_cert = x509.load_pem_x509_certificate(unb64(handshake["certificate"]))
        server_dh_public_pem = unb64(handshake["dh_public_key"])
        server_dh_signature = unb64(handshake["dh_signature"])

        verify_server_certificate(server_cert, ca_cert)
        print("Server certificate verified (trusted CA).")

        server_rsa_public_key = server_cert.public_key()
        server_rsa_public_key.verify(
            server_dh_signature,
            server_dh_public_pem,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("Server's DH public key signature verified.")

        client_dh_private = dh_parameters.generate_private_key()
        client_dh_public_pem = client_dh_private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        send_packet(client, {"dh_public_key": b64(client_dh_public_pem)})

        server_dh_public = serialization.load_pem_public_key(server_dh_public_pem)
        shared_secret = client_dh_private.exchange(server_dh_public)

        from cryptography.hazmat.primitives import hashes as crypto_hashes
        digest = crypto_hashes.Hash(crypto_hashes.SHA256())
        digest.update(shared_secret)
        session_key = digest.finalize()

        print("Ephemeral DH exchange completed.")
        print("Initial AES-256 key fingerprint:", fingerprint(session_key))

        for transaction_number in range(1, TRANSACTIONS_TO_SEND + 1):
            transaction = (
                f"Transaction ID: {1000 + transaction_number}, "
                f"Amount: {transaction_number * 100} EGP"
            )
            transaction_bytes = transaction.encode("utf-8")

            signature = client_private_key.sign(
                transaction_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

            nonce = os.urandom(12)
            ciphertext = AESGCM(session_key).encrypt(
                nonce, transaction_bytes, AAD
            )

            send_packet(client, {
                "type": "transaction",
                "number": transaction_number,
                "nonce": b64(nonce),
                "ciphertext": b64(ciphertext),
                "signature": b64(signature)
            })

            response = recv_packet(client)
            print(
                f"Transaction {transaction_number}: "
                f"{response['status']} - {response['message']}"
            )

            if response["status"] != "ACCEPTED":
                raise RuntimeError("Server rejected a transaction; stopping.")

            if transaction_number % ROTATE_EVERY == 0 and transaction_number < TRANSACTIONS_TO_SEND:
                counter = transaction_number // ROTATE_EVERY
                salt = generate_salt()
                mac = rotation_authentication(session_key, salt, counter)

                send_packet(client, {
                    "type": "rotate",
                    "counter": counter,
                    "salt": b64(salt),
                    "mac": b64(mac)
                })

                rotation_response = recv_packet(client)
                if rotation_response["status"] != "ROTATED":
                    raise RuntimeError("Server did not confirm key rotation.")

                old_fingerprint = fingerprint(session_key)
                session_key = rotate_key(session_key, salt, counter)
                new_fingerprint = fingerprint(session_key)

                print(f"\nKEY ROTATION {counter} COMPLETED")
                print("Old key fingerprint:", old_fingerprint)
                print("New key fingerprint:", new_fingerprint)
                print("Key changed:", old_fingerprint != new_fingerprint, "\n")

        print("All transactions completed over one TCP connection.")


if __name__ == "__main__":
    main()