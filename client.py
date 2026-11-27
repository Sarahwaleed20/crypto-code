import socket
import struct

from crypto_utils import encrypt_message


HOST = "127.0.0.1"
PORT = 5000


message = "Transaction ID: 1001, Amount: 5000 EGP"

nonce, ciphertext = encrypt_message(message)

data = nonce + ciphertext

print("Original transaction:")
print(message)

print("\nNonce:")
print(nonce.hex().upper())

print("\nEncrypted transaction:")
print(ciphertext.hex().upper())

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

client.connect((HOST, PORT))

client.sendall(struct.pack("!I", len(data)))

client.sendall(data)

print("\nEncrypted transaction sent successfully!")

client.close()