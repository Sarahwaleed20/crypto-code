import socket
import base64
from pathlib import Path
from transaction_log import append_transaction

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import send_packet, recv_packet
from key_rotation import (
    rotate_key, fingerprint, verify_rotation
)

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 5000
AAD = b"LegacyBank-Milestone4-Transaction-v1"
ROTATE_EVERY = 5


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    return base64.b64decode(value.encode("ascii"))


def derive_initial_key(shared_secret):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(shared_secret)
    return digest.finalize()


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
        client_dh_public = serialization.load_pem_public_key(
            unb64(client_packet["dh_public_key"])
        )
        shared_secret = server_dh_private.exchange(client_dh_public)
        session_key = derive_initial_key(shared_secret)

        print("Ephemeral DH exchange completed.")
        print("Initial AES-256 key fingerprint:", fingerprint(session_key))

        client_public_key = serialization.load_pem_public_key(
            (HERE / "client_public.pem").read_bytes()
        )

        expected_rotation = 1
        transaction_count = 0

        while True:
            packet = recv_packet(conn)

            if packet.get("type") == "transaction":
                number = packet["number"]
                nonce = unb64(packet["nonce"])
                ciphertext = unb64(packet["ciphertext"])
                signature = unb64(packet["signature"])

                plaintext = AESGCM(session_key).decrypt(
                    nonce, ciphertext, AAD
                )

                client_public_key.verify(
                    signature,
                    plaintext,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                append_transaction(plaintext.decode("utf-8"))

                transaction_count += 1
                print("\nAES-GCM decryption successful.")
                print("Client signature VALID.")
                print("Accepted transaction:", plaintext.decode("utf-8"))

                send_packet(conn, {
                    "status": "ACCEPTED",
                    "message": "Decryption and client signature verification successful."
                })

            elif packet.get("type") == "rotate":
                counter = packet["counter"]
                salt = unb64(packet["salt"])
                received_mac = unb64(packet["mac"])

                if counter != expected_rotation:
                    raise ValueError("Unexpected key rotation counter")

                if transaction_count != counter * ROTATE_EVERY:
                    raise ValueError("Rotation requested at the wrong transaction count")

                if not verify_rotation(session_key, salt, counter, received_mac):
                    raise ValueError("Key rotation authentication failed")

                old_fingerprint = fingerprint(session_key)
                session_key = rotate_key(session_key, salt, counter)
                new_fingerprint = fingerprint(session_key)

                print(f"\nKEY ROTATION {counter} COMPLETED")
                print("Old key fingerprint:", old_fingerprint)
                print("New key fingerprint:", new_fingerprint)
                print("Key changed:", old_fingerprint != new_fingerprint)

                expected_rotation += 1
                send_packet(conn, {
                    "status": "ROTATED",
                    "message": "New AES-256 session key installed."
                })

            else:
                raise ValueError("Unknown packet type")

    except ConnectionError:
        print("Client disconnected.")
    except Exception as e:
        print("Session stopped:", type(e).__name__, str(e))
        try:
            send_packet(conn, {
                "status": "REJECTED",
                "message": "Transaction or key rotation verification failed."
            })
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
        print(f"Legacy Bank key-rotation server listening on {HOST}:{PORT}")
        print("Waiting for client...")
        while True:
            conn, address = server.accept()
            print("Connection from:", address)
            handle_client(conn)


if __name__ == "__main__":
    main()
