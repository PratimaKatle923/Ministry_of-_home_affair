import os
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from app.core.config import VAULT_DIR, MAX_UPLOAD_SIZE, ALLOWED_EXTENSIONS
from app.core.security import compute_sha256, encrypt_bytes, decrypt_bytes, verify_file_integrity
from app.db.database import get_db_connection
from app.services.audit_service import log_audit_event
from app.services.ocr_service import extract_text_from_file


def save_uploaded_document(
    case_id: int,
    title: str,
    doc_type: str,
    tags: str,
    file_bytes: bytes,
    filename: str,
    mime_type: str,
    user_id: int,
    user_name: str,
    user_role: str,
    ip_address: str = "127.0.0.1"
) -> Dict[str, Any]:
    """
    Ingest, validate, compute SHA-256, encrypt with AES-256, and store document in vault.
    Logs immutable digital chain-of-custody event.
    """
    # 1. Validation
    if len(file_bytes) > MAX_UPLOAD_SIZE:
        raise ValueError(f"File exceeds maximum allowed upload size of {MAX_UPLOAD_SIZE // (1024*1024)}MB.")

    ext = Path(filename).suffix.lower()
    if ext and ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"File extension '{ext}' is not permitted in legal repository.")

    # 2. Cryptographic Checksum before encryption
    sha256_hash = compute_sha256(file_bytes)
    
    # 3. Server-side AES-256 Encryption
    encrypted_data = encrypt_bytes(file_bytes)

    # 4. OCR / Text Extraction
    extracted_text = extract_text_from_file(file_bytes, filename, mime_type)

    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    cursor = conn.cursor()

    # 5. Insert Document entity
    cursor.execute(
        """INSERT INTO documents (
            case_id, title, current_version_id, tags, doc_type, is_archived, retention_flag, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (case_id, title, None, tags, doc_type, 0, "Active", user_id, now_iso)
    )
    document_id = cursor.lastrowid

    # 6. Save encrypted blob to vault
    blob_filename = f"blob_doc_{document_id}_v1.enc"
    blob_path = VAULT_DIR / blob_filename
    with open(blob_path, "wb") as f:
        f.write(encrypted_data)

    # 7. Insert Version 1 entity
    cursor.execute(
        """INSERT INTO document_versions (
            document_id, version_number, storage_path, sha256_hash, encrypted, size, mime_type, extracted_text, uploaded_by, uploaded_at, change_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (document_id, 1, str(blob_path), sha256_hash, 1, len(file_bytes), mime_type, extracted_text, user_id, now_iso, "Initial Evidence Intake & AES-256 Vault Encryption")
    )
    version_id = cursor.lastrowid

    # Update document current_version_id
    cursor.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (version_id, document_id))
    conn.commit()
    conn.close()

    # 8. Append-only Digital Chain of Custody logging
    log_audit_event(
        user_id=user_id,
        user_name=user_name,
        user_role=user_role,
        case_id=case_id,
        document_id=document_id,
        action="DOCUMENT_UPLOAD",
        ip_address=ip_address,
        details=f"Uploaded '{title}' (v1, {len(file_bytes)} bytes). Computed SHA-256: {sha256_hash[:16]}... AES-256 Encrypted."
    )

    return {
        "id": document_id,
        "case_id": case_id,
        "title": title,
        "doc_type": doc_type,
        "version_number": 1,
        "sha256_hash": sha256_hash,
        "size": len(file_bytes),
        "encrypted": True,
        "created_at": now_iso
    }


def add_document_version(
    document_id: int,
    file_bytes: bytes,
    filename: str,
    mime_type: str,
    change_summary: str,
    user_id: int,
    user_name: str,
    user_role: str,
    ip_address: str = "127.0.0.1"
) -> Dict[str, Any]:
    """
    Append an immutable new version to an existing document.
    Prior versions remain intact and cryptographically verifiable.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM documents WHERE id = ?", (document_id,))
    doc = cursor.fetchone()
    if not doc:
        conn.close()
        raise ValueError("Document not found.")

    # Find highest version number
    cursor.execute("SELECT MAX(version_number) as max_v FROM document_versions WHERE document_id = ?", (document_id,))
    max_row = cursor.fetchone()
    next_version = (max_row["max_v"] or 0) + 1

    # Cryptographic Checksum & AES-256 Encryption
    sha256_hash = compute_sha256(file_bytes)
    encrypted_data = encrypt_bytes(file_bytes)
    extracted_text = extract_text_from_file(file_bytes, filename, mime_type)

    now_iso = datetime.now(timezone.utc).isoformat()
    blob_filename = f"blob_doc_{document_id}_v{next_version}.enc"
    blob_path = VAULT_DIR / blob_filename
    with open(blob_path, "wb") as f:
        f.write(encrypted_data)

    cursor.execute(
        """INSERT INTO document_versions (
            document_id, version_number, storage_path, sha256_hash, encrypted, size, mime_type, extracted_text, uploaded_by, uploaded_at, change_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (document_id, next_version, str(blob_path), sha256_hash, 1, len(file_bytes), mime_type, extracted_text, user_id, now_iso, change_summary)
    )
    new_version_id = cursor.lastrowid

    # Update document current version
    cursor.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (new_version_id, document_id))
    conn.commit()
    conn.close()

    # Log chain of custody event
    log_audit_event(
        user_id=user_id,
        user_name=user_name,
        user_role=user_role,
        case_id=doc["case_id"],
        document_id=document_id,
        action="VERSION_CREATE",
        ip_address=ip_address,
        details=f"Created Version v{next_version} for '{doc['title']}'. Reason: {change_summary}. SHA-256: {sha256_hash[:16]}..."
    )

    return {
        "document_id": document_id,
        "version_number": next_version,
        "version_id": new_version_id,
        "sha256_hash": sha256_hash,
        "size": len(file_bytes),
        "uploaded_at": now_iso
    }


def get_document_details(document_id: int) -> Optional[Dict[str, Any]]:
    """Retrieve document metadata, current version info, and complete version history list."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT d.*, c.case_number, c.title as case_title, c.case_type, u.name as creator_name
        FROM documents d
        JOIN cases c ON d.case_id = c.id
        JOIN users u ON d.created_by = u.id
        WHERE d.id = ?
    """, (document_id,))
    doc_row = cursor.fetchone()
    if not doc_row:
        conn.close()
        return None

    doc = dict(doc_row)

    # Get all versions
    cursor.execute("""
        SELECT v.*, u.name as uploader_name
        FROM document_versions v
        JOIN users u ON v.uploaded_by = u.id
        WHERE v.document_id = ?
        ORDER BY v.version_number DESC
    """, (document_id,))
    versions = [dict(v) for v in cursor.fetchall()]
    doc["versions"] = versions

    # Get redactions
    cursor.execute("""
        SELECT r.*, u.name as creator_name
        FROM redactions r
        JOIN users u ON r.created_by = u.id
        WHERE r.document_id = ?
        ORDER BY r.id ASC
    """, (document_id,))
    redactions = [dict(r) for r in cursor.fetchall()]
    doc["redactions"] = redactions

    conn.close()
    return doc


def get_decrypted_document_bytes(
    document_id: int,
    version_number: Optional[int] = None,
    user_id: Optional[int] = None,
    user_name: Optional[str] = None,
    user_role: Optional[str] = None,
    ip_address: str = "127.0.0.1",
    audit_action: str = "DOCUMENT_DOWNLOAD"
) -> Tuple[bytes, str, str, str]:
    """
    Read encrypted blob from vault, decrypt with AES-256, verify SHA-256 integrity,
    and log chain of custody event.
    Returns: (decrypted_bytes, filename, mime_type, sha256_hash)
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM documents WHERE id = ?", (document_id,))
    doc = cursor.fetchone()
    if not doc:
        conn.close()
        raise ValueError("Document not found.")

    if version_number:
        cursor.execute("SELECT * FROM document_versions WHERE document_id = ? AND version_number = ?", (document_id, version_number))
    else:
        cursor.execute("SELECT * FROM document_versions WHERE id = ?", (doc["current_version_id"],))

    version_row = cursor.fetchone()
    conn.close()

    if not version_row:
        raise ValueError("Document version not found.")

    blob_path = Path(version_row["storage_path"])
    if not blob_path.exists():
        raise FileNotFoundError(f"Encrypted vault blob not found at {blob_path}.")

    with open(blob_path, "rb") as f:
        encrypted_bytes = f.read()

    # AES-256 Decryption
    decrypted_bytes = decrypt_bytes(encrypted_bytes)

    # Re-verify cryptographic SHA-256 integrity
    if not verify_file_integrity(decrypted_bytes, version_row["sha256_hash"]):
        raise ValueError("CRYPTOGRAPHIC INTEGRITY FAILURE: Decrypted file hash does not match vault checksum!")

    # Log chain of custody event if user info is provided
    if user_id:
        log_audit_event(
            user_id=user_id,
            user_name=user_name,
            user_role=user_role,
            case_id=doc["case_id"],
            document_id=document_id,
            action=audit_action,
            ip_address=ip_address,
            details=f"Decrypted and accessed '{doc['title']}' (v{version_row['version_number']}). SHA-256 verified."
        )

    # Derive filename
    ext = ".txt" if "text" in version_row["mime_type"] else ".bin"
    if "pdf" in version_row["mime_type"]:
        ext = ".pdf"
    elif "image/png" in version_row["mime_type"]:
        ext = ".png"
    elif "image/jpeg" in version_row["mime_type"]:
        ext = ".jpg"

    safe_title = "".join(c for c in doc["title"] if c.isalnum() or c in (' ', '_', '-')).rstrip()
    filename = f"{safe_title}_v{version_row['version_number']}{ext}"

    return decrypted_bytes, filename, version_row["mime_type"], version_row["sha256_hash"]


def search_documents(
    query: str,
    case_id: Optional[int] = None,
    doc_type: Optional[str] = None,
    allowed_case_ids: Optional[List[int]] = None
) -> List[Dict[str, Any]]:
    """Full-text search across document titles, OCR extracted text, tags, and case numbers."""
    conn = get_db_connection()
    cursor = conn.cursor()

    sql = """
        SELECT d.id, d.title, d.doc_type, d.tags, d.created_at, d.case_id,
               c.case_number, c.title as case_title,
               v.version_number, v.sha256_hash, v.size, v.mime_type, v.extracted_text
        FROM documents d
        JOIN cases c ON d.case_id = c.id
        JOIN document_versions v ON d.current_version_id = v.id
        WHERE 1=1
    """
    params = []

    # Ethical wall filter
    if allowed_case_ids is not None:
        if not allowed_case_ids:
            conn.close()
            return []
        placeholders = ",".join(["?"] * len(allowed_case_ids))
        sql += f" AND d.case_id IN ({placeholders})"
        params.extend(allowed_case_ids)

    if case_id:
        sql += " AND d.case_id = ?"
        params.append(case_id)

    if doc_type:
        sql += " AND d.doc_type = ?"
        params.append(doc_type)

    if query.strip():
        q_wildcard = f"%{query.strip()}%"
        sql += " AND (d.title LIKE ? OR d.tags LIKE ? OR v.extracted_text LIKE ? OR c.case_number LIKE ? OR c.title LIKE ?)"
        params.extend([q_wildcard, q_wildcard, q_wildcard, q_wildcard, q_wildcard])

    sql += " ORDER BY d.id DESC"
    cursor.execute(sql, params)
    rows = cursor.fetchall()
    conn.close()

    results = []
    for r in rows:
        item = dict(r)
        # Highlight snippet
        extracted = item.get("extracted_text") or ""
        snippet = ""
        if query.strip() and query.lower() in extracted.lower():
            start_idx = max(0, extracted.lower().find(query.lower()) - 40)
            end_idx = min(len(extracted), start_idx + 160)
            snippet = f"...{extracted[start_idx:end_idx].strip()}..."
        else:
            snippet = (extracted[:150] + "...") if len(extracted) > 150 else extracted
        item["snippet"] = snippet
        results.append(item)

    return results


def add_redaction(
    document_id: int,
    version_number: int,
    redaction_type: str,
    label: str,
    coordinates: dict,
    user_id: int,
    user_name: str,
    user_role: str,
    page_number: int = 1,
    ip_address: str = "127.0.0.1"
) -> Dict[str, Any]:
    """Add a legal redaction or PII mask to a document."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM documents WHERE id = ?", (document_id,))
    doc = cursor.fetchone()
    if not doc:
        conn.close()
        raise ValueError("Document not found.")

    now_iso = datetime.now(timezone.utc).isoformat()
    coords_json = os.path.exists("") if False else ""
    cursor.execute(
        """INSERT INTO redactions (
            document_id, version_number, page_number, redaction_type, label, coordinates_json, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (document_id, version_number, page_number, redaction_type, label, str(coordinates).replace("'", '"'), user_id, now_iso)
    )
    redaction_id = cursor.lastrowid
    conn.commit()
    conn.close()

    log_audit_event(
        user_id=user_id,
        user_name=user_name,
        user_role=user_role,
        case_id=doc["case_id"],
        document_id=document_id,
        action="REDACTION_APPLIED",
        ip_address=ip_address,
        details=f"Applied {redaction_type} redaction ('{label}') to document '{doc['title']}'."
    )

    return {
        "id": redaction_id,
        "document_id": document_id,
        "version_number": version_number,
        "redaction_type": redaction_type,
        "label": label,
        "created_at": now_iso
    }
