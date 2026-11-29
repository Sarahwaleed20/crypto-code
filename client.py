import socket
import base64
import hashlib
import os
from pathlib import Path
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, dh
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import send_packet, recv_packet

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 5000
AAD = b"LegacyBank-Milestone3-Transaction-v1"

def b64(data):
    return base64.b64encode(data).decode("ascii")

def unb64(text):
    return base64.b64decode(text.encode("ascii"))

def derive_session_key(shared_secret):
    return hashlib.sha256(shared_secret).digest()

def verify_server_certificate(cert, ca_cert):
    now = datetime.now(timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise ValueError("Server certificate is expired or not yet valid")

    ca_public_key = ca_cert.public_key()
    ca_public_key.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm
    )

    if cert.issuer != ca_cert.subject:
        raise ValueError("Server certificate issuer is not the trusted CA")

    if cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value != "LegacyBankServer":
        raise ValueError("Unexpected server identity")

def main():
    transaction = input("Enter transaction (e.g. Transaction ID: 1001, Amount: 500 EGP): ")
    transaction_bytes = transaction.encode("utf-8")

    client_private_key = serialization.load_pem_private_key(
        (HERE / "client_private.pem").read_bytes(), password=None
    )

    ca_cert = x509.load_pem_x509_certificate((HERE / "ca_cert.pem").read_bytes())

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

        dh_parameters = serialization.load_pem_parameters(
            (HERE / "dh_parameters.pem").read_bytes()
        )
        client_dh_private = dh_parameters.generate_private_key()
        client_dh_public_pem = client_dh_private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )

        send_packet(client, {"dh_public_key": b64(client_dh_public_pem)})

        server_dh_public = serialization.load_pem_public_key(server_dh_public_pem)
        shared_secret = client_dh_private.exchange(server_dh_public)
        session_key = derive_session_key(shared_secret)
        print("Ephemeral DH exchange completed. AES-256 session key derived.")

        transaction_signature = client_private_key.sign(
            transaction_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        nonce = os.urandom(12)  
        ciphertext = AESGCM(session_key).encrypt(nonce, transaction_bytes, AAD)

        send_packet(client, {
            "nonce": b64(nonce),
            "ciphertext": b64(ciphertext),
            "signature": b64(transaction_signature)
        })
        print("Encrypted and signed transaction sent.")

        response = recv_packet(client)
        print("Server response:", response["status"])
        print(response["message"])

if __name__ == "__main__":
    main()
