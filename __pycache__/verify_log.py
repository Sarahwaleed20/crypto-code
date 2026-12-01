import json
from datetime import datetime, timezone
from pathlib import Path

from transaction_log import calculate_hash, GENESIS_HASH, LOG_FILE

ALERT_FILE = Path(__file__).resolve().parent / "security_alerts.log"


def report_tampering(message):
    alert = f"{datetime.now(timezone.utc).isoformat()} - TAMPERING DETECTED: {message}"
    print("\n[ALERT] " + alert)
    with ALERT_FILE.open("a", encoding="utf-8") as file:
        file.write(alert + "\n")


def verify_log():
    if not LOG_FILE.exists():
        print("No transaction log found. Run the client and server first.")
        return False

    expected_previous_hash = GENESIS_HASH
    expected_sequence = 1

    with LOG_FILE.open("r", encoding="utf-8") as log:
        for line_number, line in enumerate(log, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                stored_hash = entry.get("entry_hash")
                entry_without_hash = {
                    key: value for key, value in entry.items()
                    if key != "entry_hash"
                }

                if entry.get("sequence") != expected_sequence:
                    report_tampering(
                        f"Unexpected sequence number on log line {line_number}."
                    )
                    return False

                if entry.get("previous_hash") != expected_previous_hash:
                    report_tampering(
                        f"Previous-hash mismatch on log line {line_number}."
                    )
                    return False

                calculated_hash = calculate_hash(entry_without_hash)
                if stored_hash != calculated_hash:
                    report_tampering(
                        f"Entry hash mismatch on log line {line_number}."
                    )
                    return False

                print(f"Entry {expected_sequence}: VALID")
                expected_previous_hash = stored_hash
                expected_sequence += 1

            except (json.JSONDecodeError, KeyError, TypeError) as error:
                report_tampering(
                    f"Invalid log data on line {line_number}: {error}"
                )
                return False

    print("\n[PASS] Transaction log integrity verified.")
    print("Total verified transactions:", expected_sequence - 1)
    print("Latest verified hash:", expected_previous_hash)
    return True


if __name__ == "__main__":
    verify_log()
