from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

def save_private_key(path, key):
    path.write_bytes(key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    ))

def save_public_key(path, key):
    path.write_bytes(key.public_key().public_bytes(
        Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))

def make_name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
now = datetime.now(timezone.utc)
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(make_name("Legacy Bank Demo CA"))
    .issuer_name(make_name("Legacy Bank Demo CA"))
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=5))
    .not_valid_after(now + timedelta(days=3650))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    .sign(ca_key, hashes.SHA256())
)
save_private_key(HERE / "ca_private.pem", ca_key)
(HERE / "ca_cert.pem").write_bytes(ca_cert.public_bytes(Encoding.PEM))

server_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
server_cert = (
    x509.CertificateBuilder()
    .subject_name(make_name("LegacyBankServer"))
    .issuer_name(ca_cert.subject)
    .public_key(server_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=5))
    .not_valid_after(now + timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
    .sign(ca_key, hashes.SHA256())
)
save_private_key(HERE / "server_private.pem", server_key)
(HERE / "server_cert.pem").write_bytes(server_cert.public_bytes(Encoding.PEM))

client_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
save_private_key(HERE / "client_private.pem", client_key)
save_public_key(HERE / "client_public.pem", client_key)

print("Generating 2048-bit DH parameters (this may take a little while)...")
dh_parameters = dh.generate_parameters(generator=2, key_size=2048)
(HERE / "dh_parameters.pem").write_bytes(
    dh_parameters.parameter_bytes(Encoding.PEM, serialization.ParameterFormat.PKCS3)
)

print("Setup complete. Keep private PEM files secret.")
print("Files created:")
for filename in [
    "ca_cert.pem", "ca_private.pem", "server_cert.pem", "server_private.pem",
    "client_private.pem", "client_public.pem", "dh_parameters.pem"
]:
    print(" -", filename)
