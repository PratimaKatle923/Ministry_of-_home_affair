import os
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List
from app.db.database import get_db_connection
from app.core.config import VAULT_DIR
from app.services.audit_service import verify_chain_integrity, log_audit_event


def get_system_metrics() -> Dict[str, Any]:
    """Retrieve high-level dashboard metrics for Administrators and Auditors."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) as count FROM users WHERE is_active = 1")
    total_users = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM cases WHERE status = 'Open'")
    active_cases = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM cases")
    total_cases = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM documents WHERE is_archived = 0")
    active_documents = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM document_versions")
    total_versions = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM audit_logs")
    total_audit_events = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM anomaly_alerts WHERE is_resolved = 0")
    unresolved_anomalies = cursor.fetchone()["count"]

    # Calculate vault storage size
    vault_size_bytes = 0
    if VAULT_DIR.exists():
        for file in VAULT_DIR.glob("*"):
            if file.is_file():
                vault_size_bytes += file.stat().st_size

    # Verify audit chain status
    chain_status = verify_chain_integrity()

    conn.close()

    return {
        "total_users": total_users,
        "active_cases": active_cases,
        "total_cases": total_cases,
        "active_documents": active_documents,
        "total_versions": total_versions,
        "total_audit_events": total_audit_events,
        "unresolved_anomalies": unresolved_anomalies,
        "vault_storage_bytes": vault_size_bytes,
        "vault_storage_kb": round(vault_size_bytes / 1024, 2),
        "chain_intact": chain_status["verified"],
        "chain_status": chain_status["status"],
        "latest_root_hash": chain_status.get("latest_root_hash", "N/A")
    }


def record_anomaly(
    event_type: str,
    severity: str,
    details: str,
    user_id: int = None,
    user_email: str = None,
    ip_address: str = "127.0.0.1"
) -> Dict[str, Any]:
    """Record a security intrusion attempt or anomaly event."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """INSERT INTO anomaly_alerts (
            user_id, user_email, event_type, severity, details, ip_address, created_at, is_resolved
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)""",
        (user_id, user_email, event_type, severity, details, ip_address, now_iso)
    )
    new_id = cursor.lastrowid
    conn.commit()
    conn.close()

    log_audit_event(
        user_id=user_id,
        user_name=user_email or "Security Monitor",
        user_role="System Watchdog",
        case_id=None,
        document_id=None,
        action="ANOMALY_DETECTED",
        ip_address=ip_address,
        details=f"[{severity}] {event_type}: {details}"
    )

    return {
        "id": new_id,
        "event_type": event_type,
        "severity": severity,
        "created_at": now_iso
    }


def list_anomalies(limit: int = 50) -> List[Dict[str, Any]]:
    """Fetch security anomaly alerts."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM anomaly_alerts ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def resolve_anomaly(anomaly_id: int, user_id: int, user_name: str, user_role: str) -> bool:
    """Mark an anomaly alert as resolved by an Administrator."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE anomaly_alerts SET is_resolved = 1 WHERE id = ?", (anomaly_id,))
    conn.commit()
    conn.close()

    log_audit_event(
        user_id=user_id,
        user_name=user_name,
        user_role=user_role,
        case_id=None,
        document_id=None,
        action="ANOMALY_RESOLVED",
        ip_address="127.0.0.1",
        details=f"Resolved security alert #{anomaly_id}."
    )
    return True


def run_retention_policy_check(user_id: int, user_name: str, user_role: str) -> Dict[str, Any]:
    """
    Evaluate retention rules against all documents and cases.
    Auto-flags records that have surpassed legal retention requirements for review/archival.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Load retention policies
    cursor.execute("SELECT * FROM retention_policies")
    policies = {r["case_type"].lower(): r["retention_years"] for r in cursor.fetchall()}

    # Fetch documents with their case type and creation date
    cursor.execute("""
        SELECT d.id, d.title, d.created_at, d.retention_flag, c.case_type, c.case_number
        FROM documents d
        JOIN cases c ON d.case_id = c.id
        WHERE d.is_archived = 0
    """)
    docs = cursor.fetchall()

    now = datetime.now(timezone.utc)
    flagged_count = 0
    active_count = 0

    for d in docs:
        c_type = d["case_type"].lower()
        retention_years = policies.get(c_type, 7)
        created_dt = datetime.fromisoformat(d["created_at"].replace("Z", "+00:00"))
        age_years = (now - created_dt).days / 365.25

        if age_years >= retention_years:
            flagged_count += 1
            cursor.execute("UPDATE documents SET retention_flag = 'Eligible for Archival' WHERE id = ?", (d["id"],))
        else:
            active_count += 1
            cursor.execute("UPDATE documents SET retention_flag = 'Active' WHERE id = ?", (d["id"],))

    conn.commit()
    conn.close()

    log_audit_event(
        user_id=user_id,
        user_name=user_name,
        user_role=user_role,
        case_id=None,
        document_id=None,
        action="RETENTION_CHECK",
        ip_address="127.0.0.1",
        details=f"Executed legal retention audit. Active: {active_count}, Flagged for Archival: {flagged_count}."
    )

    return {
        "total_evaluated": len(docs),
        "active_documents": active_count,
        "flagged_for_archival": flagged_count,
        "evaluated_at": now.isoformat()
    }
