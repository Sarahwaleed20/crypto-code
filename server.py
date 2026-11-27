import socket
import struct

from crypto_utils import decrypt_message


HOST = "127.0.0.1"
PORT = 5000


def receive_exactly(connection, size):
    data = b""

    while len(data) < size:
        part = connection.recv(size - len(data))

        if not part:
            raise ConnectionError("Connection closed")

        data += part

    return data


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.bind((HOST, PORT))
server.listen(1)

print("Server waiting for client...")

connection, address = server.accept()

print("Client connected!")

try:
    length_data = receive_exactly(connection, 4)

    length = struct.unpack("!I", length_data)[0]

    data = receive_exactly(connection, length)

    nonce = data[:12]

    ciphertext = data[12:]

    print("\nReceived nonce:")
    print(nonce.hex().upper())

    print("\nReceived encrypted data:")
    print(ciphertext.hex().upper())

    # Decrypt and verify authentication tag
    message = decrypt_message(nonce, ciphertext)

    print("\nAuthentication successful!")

    print("\nDecrypted transaction:")
    print(message)

except Exception as error:
    print("\nTransaction rejected!")
    print("Decryption or authentication failed.")
    print("Error:", error)

finally:
    connection.close()
    server.close()
