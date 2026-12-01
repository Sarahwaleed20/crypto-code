import re
from pathlib import Path

files_to_check = [
    "client.py",
    "server.py",
    "common.py",
    "setup_keys.py"
]

forbidden = {
    "DES": r"\bDES\b|\bDES3\b",
    "MD5": r"\bMD5\b|\bmd5\b",
    "ECB": r"\bECB\b"
}

required = {
    "AES-GCM": r"AESGCM",
    "SHA-256": r"SHA256|sha256",
    "RSA": r"RSA|rsa",
    "Diffie-Hellman": r"DH|diffie"
}

all_code = ""

for filename in files_to_check:
    path = Path(filename)

    if path.exists():
        content = path.read_text(encoding="utf-8")
        all_code += content + "\n"
    else:
        print("WARNING: Missing file:", filename)

print("=" * 40)
print("LEGACY BANK CRYPTO AUDIT")
print("=" * 40)

results = []

# Check forbidden algorithms
for name, pattern in forbidden.items():
    found = re.search(pattern, all_code)

    if found:
        result = name + ": DETECTED"
        passed = False
    else:
        result = name + ": NOT DETECTED"
        passed = True

    print(result)
    results.append(passed)

print()

for name, pattern in required.items():
    found = re.search(pattern, all_code, re.IGNORECASE)

    if found:
        result = name + ": DETECTED"
        passed = True
    else:
        result = name + ": NOT DETECTED"
        passed = False

    print(result)
    results.append(passed)

print()

if all(results):
    final_result = "PASS"
else:
    final_result = "FAIL"

print("FINAL RESULT:", final_result)

with open("crypto_audit_report.txt", "w") as report:
    report.write("LEGACY BANK CRYPTO AUDIT\n")
    report.write("=" * 40 + "\n")

    for name, pattern in forbidden.items():
        found = re.search(pattern, all_code)
        status = "DETECTED" if found else "NOT DETECTED"
        report.write(name + ": " + status + "\n")

    for name, pattern in required.items():
        found = re.search(pattern, all_code, re.IGNORECASE)
        status = "DETECTED" if found else "NOT DETECTED"
        report.write(name + ": " + status + "\n")

    report.write("\nFINAL RESULT: " + final_result)

print("Report saved as crypto_audit_report.txt")