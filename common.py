import json
import struct
from cryptography.hazmat.primitives import serialization

def send_packet(sock, obj):
    data = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack("!I", len(data)) + data)

def recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Connection closed before packet was complete")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

def recv_packet(sock):
    length = struct.unpack("!I", recv_exact(sock, 4))[0]
    data = recv_exact(sock, length)
    return json.loads(data.decode("utf-8"))

def pem_public_key(pem_bytes):
    return serialization.load_pem_public_key(pem_bytes)

def pem_private_key(pem_bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)
