import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from app.db.database import get_db_connection
from app.services.audit_service import log_audit_event


def get_user_accessible_case_ids(user_id: int, user_role: str) -> Optional[List[int]]:
    """
    Returns list of accessible case IDs under ethical wall isolation.
    Returns None if user is Administrator (can access all cases).
    """
    if user_role == "Administrator":
        return None  # None indicates all cases are accessible

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT case_id FROM case_access WHERE user_id = ?
        UNION
        SELECT id as case_id FROM cases WHERE created_by = ?
    """, (user_id, user_id))
    rows = cursor.fetchall()
    conn.close()
    return [r["case_id"] for r in rows]


def list_cases(user_id: int, user_role: str, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    """List cases accessible to user with ethical wall enforcement."""
    conn = get_db_connection()
    cursor = conn.cursor()

    accessible_ids = get_user_accessible_case_ids(user_id, user_role)

    sql = """
        SELECT c.*, u.name as creator_name,
               (SELECT COUNT(*) FROM documents d WHERE d.case_id = c.id) as document_count
        FROM cases c
        JOIN users u ON c.created_by = u.id
        WHERE 1=1
    """
    params = []

    if accessible_ids is not None:
        if not accessible_ids:
            conn.close()
            return []
        placeholders = ",".join(["?"] * len(accessible_ids))
        sql += f" AND c.id IN ({placeholders})"
        params.extend(accessible_ids)

    if status_filter:
        sql += " AND c.status = ?"
        params.append(status_filter)

    sql += " ORDER BY c.id DESC"
    cursor.execute(sql, params)
    rows = cursor.fetchall()
    conn.close()

    result = []
    for r in rows:
        item = dict(r)
        try:
            item["assigned_officers"] = json.loads(item.get("assigned_officers") or "[]")
        except Exception:
            item["assigned_officers"] = []
        result.append(item)
    return result


def get_case_by_id(case_id: int, user_id: int, user_role: str) -> Optional[Dict[str, Any]]:
    """Retrieve single case details and its documents, verifying ethical wall access."""
    accessible_ids = get_user_accessible_case_ids(user_id, user_role)
    if accessible_ids is not None and case_id not in accessible_ids:
        return None  # Ethical wall: return None to prevent information leakage

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT c.*, u.name as creator_name
        FROM cases c
        JOIN users u ON c.created_by = u.id
        WHERE c.id = ?
    """, (case_id,))
    case_row = cursor.fetchone()
    if not case_row:
        conn.close()
        return None

    case_data = dict(case_row)
    try:
        case_data["assigned_officers"] = json.loads(case_data.get("assigned_officers") or "[]")
    except Exception:
        case_data["assigned_officers"] = []

    # Get documents in this case
    cursor.execute("""
        SELECT d.*, v.version_number, v.sha256_hash, v.size, v.mime_type, v.uploaded_at, u.name as creator_name
        FROM documents d
        JOIN document_versions v ON d.current_version_id = v.id
        JOIN users u ON d.created_by = u.id
        WHERE d.case_id = ?
        ORDER BY d.id DESC
    """, (case_id,))
    case_data["documents"] = [dict(d) for d in cursor.fetchall()]

    # Get access list
    cursor.execute("""
        SELECT ca.*, u.name as user_name, u.email, u.role_id, r.name as role_name
        FROM case_access ca
        JOIN users u ON ca.user_id = u.id
        JOIN roles r ON u.role_id = r.id
        WHERE ca.case_id = ?
    """, (case_id,))
    case_data["access_list"] = [dict(a) for a in cursor.fetchall()]

    conn.close()
    return case_data


def create_case(
    case_number: str,
    title: str,
    case_type: str,
    description: str,
    assigned_officers: List[str],
    retention_years: int,
    user_id: int,
    user_name: str,
    user_role: str,
    ip_address: str = "127.0.0.1"
) -> Dict[str, Any]:
    """Create a new case and set initial ownership grant."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """INSERT INTO cases (
            case_number, title, case_type, status, description, assigned_officers, created_by, created_at, retention_years
        ) VALUES (?, ?, ?, 'Open', ?, ?, ?, ?, ?)""",
        (case_number, title, case_type, description, json.dumps(assigned_officers), user_id, now_iso, retention_years)
    )
    case_id = cursor.lastrowid

    # Automatically grant Owner access to creator
    cursor.execute(
        """INSERT INTO case_access (case_id, user_id, access_level, granted_by, granted_at)
        VALUES (?, ?, 'Owner', ?, ?)""",
        (case_id, user_id, user_id, now_iso)
    )

    conn.commit()
    conn.close()

    # Log chain of custody
    log_audit_event(
        user_id=user_id,
        user_name=user_name,
        user_role=user_role,
        case_id=case_id,
        document_id=None,
        action="CASE_CREATE",
        ip_address=ip_address,
        details=f"Created Case {case_number}: '{title}' ({case_type}, Retention: {retention_years} yrs)."
    )

    return {
        "id": case_id,
        "case_number": case_number,
        "title": title,
        "case_type": case_type,
        "status": "Open",
        "created_at": now_iso
    }


def grant_case_access(
    case_id: int,
    target_user_id: int,
    access_level: str,
    granter_id: int,
    granter_name: str,
    granter_role: str,
    ip_address: str = "127.0.0.1"
) -> Dict[str, Any]:
    """Grant or update user permissions on a case (Ethical wall ACL management)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM case_access WHERE case_id = ? AND user_id = ?", (case_id, target_user_id))
    existing = cursor.fetchone()

    if existing:
        cursor.execute(
            "UPDATE case_access SET access_level = ?, granted_by = ?, granted_at = ? WHERE id = ?",
            (access_level, granter_id, now_iso, existing["id"])
        )
    else:
        cursor.execute(
            "INSERT INTO case_access (case_id, user_id, access_level, granted_by, granted_at) VALUES (?, ?, ?, ?, ?)",
            (case_id, target_user_id, access_level, granter_id, now_iso)
        )

    # Fetch target user name
    cursor.execute("SELECT name, email FROM users WHERE id = ?", (target_user_id,))
    target_user = cursor.fetchone()
    conn.commit()
    conn.close()

    target_name = target_user["name"] if target_user else f"User #{target_user_id}"
    log_audit_event(
        user_id=granter_id,
        user_name=granter_name,
        user_role=granter_role,
        case_id=case_id,
        document_id=None,
        action="ACCESS_GRANT",
        ip_address=ip_address,
        details=f"Granted '{access_level}' permissions to {target_name} on Case #{case_id}."
    )

    return {
        "case_id": case_id,
        "user_id": target_user_id,
        "access_level": access_level,
        "granted_at": now_iso
    }
