import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple
from app.db.database import get_db_connection
from app.core.security import compute_string_sha256

GENESIS_HASH = compute_string_sha256("GENESIS_BLOCK_SDDMS_2026_LEGAL_EVIDENCE_ROOT")

def log_audit_event(
    user_id: Optional[int],
    user_name: Optional[str],
    user_role: Optional[str],
    case_id: Optional[int],
    document_id: Optional[int],
    action: str,
    ip_address: str = "127.0.0.1",
    details: str = ""
) -> Dict[str, Any]:
    """
    Append-only Cryptographically Hash-Chained Audit Trail.
    Each entry computes entry_hash = SHA256(prev_entry_hash | user_id | case_id | document_id | action | ip | ts | details).
    This guarantees immutable, tamper-evident digital chain of custody.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Fetch the latest entry's hash to chain from
    cursor.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
    latest_row = cursor.fetchone()
    prev_entry_hash = latest_row["entry_hash"] if latest_row else GENESIS_HASH

    now_iso = datetime.now(timezone.utc).isoformat()

    # Construct canonical payload for cryptographic hashing
    canonical_payload = f"{prev_entry_hash}|{user_id}|{case_id}|{document_id}|{action}|{ip_address}|{now_iso}|{details}"
    entry_hash = compute_string_sha256(canonical_payload)

    cursor.execute(
        """INSERT INTO audit_logs (
            user_id, user_name, user_role, case_id, document_id, action, ip_address, timestamp, details, prev_entry_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (user_id, user_name, user_role, case_id, document_id, action, ip_address, now_iso, details, prev_entry_hash, entry_hash)
    )
    new_id = cursor.lastrowid
    conn.commit()
    conn.close()

    return {
        "id": new_id,
        "user_id": user_id,
        "user_name": user_name,
        "user_role": user_role,
        "case_id": case_id,
        "document_id": document_id,
        "action": action,
        "ip_address": ip_address,
        "timestamp": now_iso,
        "details": details,
        "prev_entry_hash": prev_entry_hash,
        "entry_hash": entry_hash
    }


def get_audit_trail(
    limit: int = 100,
    case_id: Optional[int] = None,
    document_id: Optional[int] = None,
    action: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieve audit logs with optional filters."""
    conn = get_db_connection()
    cursor = conn.cursor()

    query = "SELECT * FROM audit_logs WHERE 1=1"
    params = []

    if case_id:
        query += " AND case_id = ?"
        params.append(case_id)
    if document_id:
        query += " AND document_id = ?"
        params.append(document_id)
    if action:
        query += " AND action = ?"
        params.append(action)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def verify_chain_integrity() -> Dict[str, Any]:
    """
    Validate continuous cryptographic hash chain across the entire audit log.
    If any record has been modified, deleted, or inserted out of order, the chain verification fails.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()

    if not rows:
        return {
            "verified": True,
            "total_records": 0,
            "broken_index": None,
            "message": "Audit chain is empty. No integrity breaches found."
        }

    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows):
        # 1. Check prev_entry_hash matches prior link
        if row["prev_entry_hash"] != expected_prev:
            return {
                "verified": False,
                "total_records": len(rows),
                "broken_index": idx,
                "broken_log_id": row["id"],
                "reason": f"Hash link mismatch at record #{row['id']}. Expected prev_hash {expected_prev[:16]}... but found {row['prev_entry_hash'][:16]}...",
                "status": "COMPROMISED"
            }

        # 2. Recompute current hash
        payload = f"{row['prev_entry_hash']}|{row['user_id']}|{row['case_id']}|{row['document_id']}|{row['action']}|{row['ip_address']}|{row['timestamp']}|{row['details']}"
        recomputed_hash = compute_string_sha256(payload)

        if recomputed_hash != row["entry_hash"]:
            return {
                "verified": False,
                "total_records": len(rows),
                "broken_index": idx,
                "broken_log_id": row["id"],
                "reason": f"Content tampering detected at record #{row['id']}. Recomputed hash {recomputed_hash[:16]}... differs from stored hash {row['entry_hash'][:16]}...",
                "status": "COMPROMISED"
            }

        expected_prev = row["entry_hash"]

    return {
        "verified": True,
        "total_records": len(rows),
        "broken_index": None,
        "latest_root_hash": expected_prev,
        "status": "VALID",
        "message": f"Cryptographic audit chain intact. All {len(rows)} events verified with 100% mathematical integrity."
    }
