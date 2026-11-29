LEGACY BANK - MILESTONE 3 DEMO

Files:
  setup_keys.py       Creates demo RSA identities, CA certificate and DH parameters
  common.py           Shared TCP packet helpers
  server.py           Server implementation
  client.py           Client implementation

1) Install the cryptography package:
   py -m pip install cryptography

2) Run setup ONCE:
   py setup_keys.py
   (DH parameter generation can take a little time.)

3) Open Terminal 1:
   py server.py

4) Open Terminal 2:
   py client.py

5) Enter a sample transaction:
   Transaction ID: 1001, Amount: 500 EGP

The server should show that AES-GCM decryption succeeded, the client
signature is valid, and the transaction was accepted.

IMPORTANT:
This is a simplified coursework demonstration, not production banking code.
It demonstrates certificate/signature checks but omits full certificate-chain
validation, hostname validation, certificate revocation, secure key storage,
protocol hardening, and other production requirements. Do not use the generated
private keys for real systems.
