"""Tamper-evident hash-chained chronological audit log."""

import hashlib
import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from guardian.persistence.database import DatabaseManager


class AuditLogger:
    """Records chronological, hash-linked audit records.

    NOTE ON INTEGRITY:
    Hash chaining binds each event cryptographically to its predecessor,
    making accidental mutation or deletion immediately detectable.
    However, hash chains do NOT provide complete tamper-proof security
    against an attacker with direct, unrestricted write access to the SQLite file.
    """

    GENESIS_HASH = "0" * 64

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager or DatabaseManager()

    def record_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        repo_id: Optional[str] = None,
        scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Appends a new hash-linked audit event to the ledger."""
        now_str = datetime.utcnow().isoformat()
        payload_str = json.dumps(payload, sort_keys=True, default=str)

        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            # Fetch the previous event hash
            cursor.execute("SELECT event_hash FROM audit_events ORDER BY event_id DESC LIMIT 1;")
            row = cursor.fetchone()
            prev_hash = row["event_hash"] if row else self.GENESIS_HASH

            # Compute new hash: SHA256(prev_hash + event_type + timestamp + payload)
            hash_input = f"{prev_hash}|{event_type}|{now_str}|{payload_str}".encode("utf-8")
            event_hash = hashlib.sha256(hash_input).hexdigest()

            cursor.execute(
                """
                INSERT INTO audit_events (prev_hash, event_hash, event_type, repo_id, scan_id, payload_json, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (prev_hash, event_hash, event_type, repo_id, scan_id, payload_str, now_str),
            )
            conn.commit()

            return {
                "event_hash": event_hash,
                "prev_hash": prev_hash,
                "event_type": event_type,
                "timestamp": now_str,
                "payload": payload,
            }

    def verify_chain_integrity(self) -> bool:
        """Verifies that the entire audit chain is unbroken and free of tampering."""
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM audit_events ORDER BY event_id ASC;")
            rows = cursor.fetchall()

            current_expected_prev = self.GENESIS_HASH
            for row in rows:
                if row["prev_hash"] != current_expected_prev:
                    return False

                # Recompute event hash
                hash_input = f"{row['prev_hash']}|{row['event_type']}|{row['timestamp']}|{row['payload_json']}".encode("utf-8")
                computed = hashlib.sha256(hash_input).hexdigest()
                if computed != row["event_hash"]:
                    return False

                current_expected_prev = row["event_hash"]

            return True

    def get_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM audit_events ORDER BY event_id DESC LIMIT ?;", (limit,))
            rows = cursor.fetchall()
            return [
                {
                    "event_id": r["event_id"],
                    "event_hash": r["event_hash"],
                    "prev_hash": r["prev_hash"],
                    "event_type": r["event_type"],
                    "repo_id": r["repo_id"],
                    "scan_id": r["scan_id"],
                    "timestamp": r["timestamp"],
                    "payload": json.loads(r["payload_json"]),
                }
                for r in rows
            ]
