import socket
import base64
import os
import hashlib
from pathlib import Path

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
    # SHA-256 converts the DH shared secret into a 32-byte AES-256 key.
    return hashlib.sha256(shared_secret).digest()

def handle_client(conn):
    print("Client connected.")
    try:
        server_private = serialization.load_pem_private_key(
            (HERE / "server_private.pem").read_bytes(), password=None
        )
        server_cert = (HERE / "server_cert.pem").read_bytes()
        dh_parameters = serialization.load_pem_parameters(
            (HERE / "dh_parameters.pem").read_bytes()
        )

        server_dh_private = dh_parameters.generate_private_key()
        server_dh_public_pem = server_dh_private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )

        dh_signature = server_private.sign(
            server_dh_public_pem,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        send_packet(conn, {
            "type": "server_handshake",
            "certificate": b64(server_cert),
            "dh_public_key": b64(server_dh_public_pem),
            "dh_signature": b64(dh_signature)
        })

        client_packet = recv_packet(conn)
        client_dh_public_pem = unb64(client_packet["dh_public_key"])
        client_dh_public = serialization.load_pem_public_key(client_dh_public_pem)

        shared_secret = server_dh_private.exchange(client_dh_public)
        session_key = derive_session_key(shared_secret)
        print("Ephemeral DH exchange completed. AES-256 session key derived.")

        client_public_key = serialization.load_pem_public_key(
            (HERE / "client_public.pem").read_bytes()
        )

        transaction_packet = recv_packet(conn)
        nonce = unb64(transaction_packet["nonce"])
        ciphertext = unb64(transaction_packet["ciphertext"])
        signature = unb64(transaction_packet["signature"])

        aesgcm = AESGCM(session_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, AAD)

        client_public_key.verify(
            signature,
            plaintext,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        transaction = plaintext.decode("utf-8")
        print("\nAES-GCM decryption successful.")
        print("Client signature VALID.")
        print("Accepted transaction:")
        print(transaction)

        send_packet(conn, {"status": "ACCEPTED", "message": "Signature valid; transaction accepted."})

    except Exception as e:
        print("Transaction rejected:", type(e).__name__, str(e))
        try:
            send_packet(conn, {"status": "REJECTED", "message": "Handshake or transaction verification failed."})
        except Exception:
            pass
    finally:
        conn.close()
        print("Connection closed.")

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(5)
        print(f"Legacy Bank secure server listening on {HOST}:{PORT}")
        print("Waiting for client...")
        while True:
            conn, address = server.accept()
            print("Connection from:", address)
            handle_client(conn)

if __name__ == "__main__":
    main()