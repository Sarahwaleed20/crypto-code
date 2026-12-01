import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent / "transaction_log.jsonl"
GENESIS_HASH = "0" * 64


def calculate_hash(entry):
    """Calculate SHA-256 over the entry, excluding its own hash field."""
    content = json.dumps(
        entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def append_transaction(transaction_text):
    """Append an accepted transaction to the SHA-256 hash chain."""
    previous_hash = GENESIS_HASH
    sequence = 1

    if LOG_FILE.exists() and LOG_FILE.stat().st_size > 0:
        with LOG_FILE.open("r", encoding="utf-8") as log:
            for line in log:
                if line.strip():
                    previous_entry = json.loads(line)
                    previous_hash = previous_entry["entry_hash"]
                    sequence = previous_entry["sequence"] + 1

    entry = {
        "sequence": sequence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "transaction": transaction_text,
        "previous_hash": previous_hash,
    }
    entry["entry_hash"] = calculate_hash(entry)

    with LOG_FILE.open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry, ensure_ascii=False) + "\n")

    print(f"Transaction {sequence} added to integrity log.")
    print("Log entry SHA-256:", entry["entry_hash"])
    return entry
