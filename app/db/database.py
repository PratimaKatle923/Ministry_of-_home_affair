import sqlite3
import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Dict, Any, Optional
from app.core.config import DB_PATH, VAULT_DIR
from app.core.security import hash_password, generate_mfa_secret, encrypt_bytes, compute_sha256, compute_string_sha256


def get_db_connection() -> sqlite3.Connection:
    """Return a configured sqlite3 database connection with dictionary cursor row factory."""
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db():
    """Initialize database tables according to SDDMS architectural specification."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Roles table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        description TEXT,
        permission_set TEXT NOT NULL -- JSON list of permissions
    )
    """)

    # 2. Users table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role_id INTEGER NOT NULL,
        mfa_secret TEXT,
        mfa_enabled INTEGER DEFAULT 1,
        is_active INTEGER DEFAULT 1,
        last_login TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (role_id) REFERENCES roles(id)
    )
    """)

    # 3. Cases / Matters table (Matter-Centric organization)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_number TEXT UNIQUE NOT NULL,
        title TEXT NOT NULL,
        case_type TEXT NOT NULL, -- Criminal, Civil, Investigation, Forensics
        status TEXT NOT NULL DEFAULT 'Open', -- Open, Under Review, Closed, Archived
        description TEXT,
        assigned_officers TEXT, -- JSON array of officer names/IDs
        created_by INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        closed_at TEXT,
        retention_years INTEGER DEFAULT 7,
        FOREIGN KEY (created_by) REFERENCES users(id)
    )
    """)

    # 4. Case Access List (Ethical Wall enforcement)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS case_access (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        access_level TEXT NOT NULL, -- Owner, Read-Write, Read-Only
        granted_by INTEGER NOT NULL,
        granted_at TEXT NOT NULL,
        UNIQUE(case_id, user_id),
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (granted_by) REFERENCES users(id)
    )
    """)

    # 5. Documents table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        current_version_id INTEGER,
        tags TEXT, -- Comma separated or JSON
        doc_type TEXT NOT NULL, -- FIR, Chargesheet, Affidavit, Forensic Report, Evidence Media, Contract
        is_archived INTEGER DEFAULT 0,
        retention_flag TEXT DEFAULT 'Active', -- Active, Eligible for Archive, Review Pending, Destroyed
        created_by INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
        FOREIGN KEY (created_by) REFERENCES users(id)
    )
    """)

    # 6. Document Versions table (Append-Only immutable versions)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS document_versions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER NOT NULL,
        version_number INTEGER NOT NULL,
        storage_path TEXT NOT NULL, -- Path to encrypted blob in vault
        sha256_hash TEXT NOT NULL, -- File content SHA-256 before encryption
        encrypted INTEGER DEFAULT 1,
        size INTEGER NOT NULL,
        mime_type TEXT NOT NULL,
        extracted_text TEXT, -- OCR extracted full-text content for search
        uploaded_by INTEGER NOT NULL,
        uploaded_at TEXT NOT NULL,
        change_summary TEXT,
        FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
        FOREIGN KEY (uploaded_by) REFERENCES users(id)
    )
    """)

    # 7. Audit Log / Chain of Custody table (Append-Only Hash-Chained)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        user_name TEXT,
        user_role TEXT,
        case_id INTEGER,
        document_id INTEGER,
        action TEXT NOT NULL, -- UPLOAD, VIEW, DOWNLOAD, VERIFY, SHARE, REDACT, ACCESS_GRANT, LOGIN, etc.
        ip_address TEXT,
        timestamp TEXT NOT NULL,
        details TEXT,
        prev_entry_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """)

    # 8. Share Links (Watermarked & Time-Limited External Sharing)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS share_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER NOT NULL,
        version_id INTEGER,
        token TEXT UNIQUE NOT NULL,
        expires_at TEXT NOT NULL,
        created_by INTEGER NOT NULL,
        watermark_text TEXT NOT NULL,
        max_views INTEGER DEFAULT 50,
        views_count INTEGER DEFAULT 0,
        is_active INTEGER DEFAULT 1,
        created_at TEXT NOT NULL,
        FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
        FOREIGN KEY (created_by) REFERENCES users(id)
    )
    """)

    # 9. Retention Policies table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS retention_policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_type TEXT UNIQUE NOT NULL,
        retention_years INTEGER NOT NULL,
        auto_archive INTEGER DEFAULT 1,
        description TEXT,
        updated_at TEXT NOT NULL
    )
    """)

    # 10. Redactions and Legal Annotations
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS redactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER NOT NULL,
        version_number INTEGER NOT NULL,
        page_number INTEGER DEFAULT 1,
        redaction_type TEXT NOT NULL, -- PII_MASK, BLACKOUT, CLASSIFIED, NOTE
        label TEXT,
        coordinates_json TEXT, -- {x, y, width, height, text}
        created_by INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
        FOREIGN KEY (created_by) REFERENCES users(id)
    )
    """)

    # 11. Security Anomaly & Intrusion Alerts
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS anomaly_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        user_email TEXT,
        event_type TEXT NOT NULL, -- MASS_DOWNLOAD, RAPID_FAILED_LOGINS, UNAUTHORIZED_ACCESS_ATTEMPT, HASH_MISMATCH
        severity TEXT NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
        details TEXT NOT NULL,
        ip_address TEXT,
        created_at TEXT NOT NULL,
        is_resolved INTEGER DEFAULT 0
    )
    """)

    conn.commit()
    conn.close()


def seed_initial_data():
    """Populate realistic legal cases, documents with AES-256 encrypted storage, users, and chained audit logs."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Check if already seeded
    cursor.execute("SELECT COUNT(*) as count FROM users")
    if cursor.fetchone()["count"] > 0:
        conn.close()
        return

    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Seed Roles
    roles = [
        (1, "Administrator", "Full system oversight, user management, audit verification, retention policies",
         json.dumps(["admin", "manage_users", "manage_roles", "view_all_cases", "manage_retention", "verify_chain", "view_audit", "export_compliance", "view_anomalies"])),
        (2, "Investigating Officer", "Lead criminal and digital evidence investigator. Case creation, evidence ingestion, redaction",
         json.dumps(["create_case", "upload_evidence", "edit_document", "redact_evidence", "view_assigned_cases", "export_certificate", "generate_share_link"])),
        (3, "Legal Reviewer", "Prosecutor / Counsel review, affidavit analysis, redaction approval, evidence validation",
         json.dumps(["view_assigned_cases", "read_document", "redact_evidence", "download_evidence", "export_certificate", "generate_share_link"])),
        (4, "Auditor", "Independent compliance examiner. Tamper-evidence validation, digital chain of custody inspection",
         json.dumps(["view_audit", "verify_chain", "export_compliance", "view_anomalies", "read_document_metadata"])),
        (5, "Read-only Viewer", "Judicial clerk or observer with read-only view on explicitly assigned matters",
         json.dumps(["read_assigned_cases", "view_document_metadata"]))
    ]
    cursor.executemany("INSERT INTO roles (id, name, description, permission_set) VALUES (?, ?, ?, ?)", roles)

    # 2. Seed Users (with realistic email, fixed password 'SDDMS@Secure2026' or role-specific, and MFA secret)
    # Password for all demo accounts: 'LegalSecure@2026'
    password_hash = hash_password("LegalSecure@2026")
    
    # Predefined base32 secrets for effortless TOTP testing
    users = [
        (1, "Vikram Malhotra (Super Admin)", "admin@sddms.internal", password_hash, 1, "JBSWY3DPEHPK3PXP", 1, 1, now_iso, now_iso),
        (2, "Inspector Rajesh Verma", "investigator@sddms.internal", password_hash, 2, "KRSXG5CTMVRXEZLU", 1, 1, now_iso, now_iso),
        (3, "Adv. Ananya Sengupta (Senior Counsel)", "legal@sddms.internal", password_hash, 3, "MZXW633PN5XW6MZA", 1, 1, now_iso, now_iso),
        (4, "Dr. Cyrus Mistry (Compliance Auditor)", "auditor@sddms.internal", password_hash, 4, "NBSWY3DPEHPK3PXP", 1, 1, now_iso, now_iso),
        (5, "Pooja Sharma (Court Registrar)", "viewer@sddms.internal", password_hash, 5, "OBRGIZTINJWG44DS", 1, 1, now_iso, now_iso)
    ]
    cursor.executemany(
        "INSERT INTO users (id, name, email, password_hash, role_id, mfa_secret, mfa_enabled, is_active, last_login, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        users
    )

    # 3. Seed Retention Policies
    retention_rules = [
        ("Criminal", 10, 1, "Indian Penal Code / BNS felony investigations require 10-year immutable retention.", now_iso),
        ("Forensics", 15, 1, "Digital forensic disk images and memory dumps require 15-year cryptographic archival.", now_iso),
        ("Civil", 7, 1, "Commercial litigation and breach of contract disputes retained for 7 years.", now_iso),
        ("Investigation", 5, 1, "Internal compliance and workplace inquiry dossiers retained for 5 years.", now_iso),
    ]
    cursor.executemany(
        "INSERT INTO retention_policies (case_type, retention_years, auto_archive, description, updated_at) VALUES (?, ?, ?, ?, ?)",
        retention_rules
    )

    # 4. Seed Cases (Matters)
    cases = [
        (1, "CASE-2026-CR-0892", "State v. Sterling Apex Logistics (Cross-Border Fraud)", "Criminal", "Open",
         "High-profile financial fraud involving falsified maritime shipping bills and counterfeit customs manifests. Investigated under Cyber & Economic Offenses Division.",
         json.dumps(["Inspector Rajesh Verma", "Adv. Ananya Sengupta"]), 2, now_iso, None, 10),
        
        (2, "CASE-2026-FOR-0341", "Operation DarkShield: Quantum Ransomware Artifacts", "Forensics", "Under Review",
         "Seized server image memory dumps, decryptor keys, and malware command-and-control logs extracted during cyber-crime raid.",
         json.dumps(["Inspector Rajesh Verma", "Dr. Cyrus Mistry"]), 2, now_iso, None, 15),

        (3, "CASE-2026-CV-0118", "Novus Pharma v. BioGenix (Patent Infringement)", "Civil", "Open",
         "Patent litigation over synthetic mRNA delivery mechanisms. Contains high-value trade secrets protected under strict Ethical Wall isolation.",
         json.dumps(["Adv. Ananya Sengupta", "Pooja Sharma"]), 3, now_iso, None, 7),
         
        (4, "CASE-2026-INV-9904", "Internal Inquiry: Unlawful Data Exfiltration Incident", "Investigation", "Closed",
         "Completed internal ethics committee investigation regarding unauthorized document export attempt on restricted records.",
         json.dumps(["Vikram Malhotra", "Dr. Cyrus Mistry"]), 1, "2026-02-10T10:00:00Z", "2026-05-18T16:30:00Z", 5)
    ]
    cursor.executemany(
        "INSERT INTO cases (id, case_number, title, case_type, status, description, assigned_officers, created_by, created_at, closed_at, retention_years) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        cases
    )

    # 5. Seed Case Access Control (Ethical Wall)
    # Case 1: Investigator (Owner), Legal Reviewer (Read-Write), Viewer (Read-Only)
    # Case 2: Investigator (Owner), Auditor (Read-Only)
    # Case 3: Legal Reviewer (Owner), Viewer (Read-Only) [Investigator CANNOT see Case 3 due to Ethical Wall]
    # Case 4: Admin (Owner), Auditor (Read-Only)
    access_grants = [
        (1, 1, 2, "Owner", 1, now_iso),
        (2, 1, 3, "Read-Write", 2, now_iso),
        (3, 1, 5, "Read-Only", 2, now_iso),
        (4, 2, 2, "Owner", 1, now_iso),
        (5, 2, 4, "Read-Only", 2, now_iso),
        (6, 3, 3, "Owner", 1, now_iso),
        (7, 3, 5, "Read-Only", 3, now_iso),
        (8, 4, 1, "Owner", 1, now_iso),
        (9, 4, 4, "Read-Only", 1, now_iso),
    ]
    cursor.executemany(
        "INSERT INTO case_access (id, case_id, user_id, access_level, granted_by, granted_at) VALUES (?, ?, ?, ?, ?, ?)",
        access_grants
    )

    # 6. Seed Realistic Documents & Encrypted Blobs in Vault
    raw_documents = [
        {
            "id": 1,
            "case_id": 1,
            "title": "First Information Report (FIR) - No. 204/2026",
            "doc_type": "FIR",
            "tags": "FIR, Police Report, Sterling Apex, Fraud",
            "content": """CENTRAL POLICE DEPARTMENT - CYBER & ECONOMIC OFFENSES
FIRST INFORMATION REPORT (Under Section 154 Cr.P.C / Section 173 BNS)
FIR No: 204/2026 | Police Station: Special Cyber Cell | Date: 14-Jan-2026

Complainant: Director General of Foreign Trade (DGFT)
Accused: M/s Sterling Apex Logistics Ltd., Managing Director & 4 others.

Details of Offense:
The accused entities engaged in systematic falsification of export bills of lading, diverting ₹42.8 Crore in duty drawback subsidies through layered offshore accounts. Digital forensic seized ledgers corroborate duplicate invoicing and altered container serials.

Seizing Officer: Insp. Rajesh Verma (Badge #CY-8812)
Status of Evidence: Original hard drive and digital invoices locked in Evidence Locker A-3.""",
            "filename": "FIR_204_2026_Sterling_Apex.txt",
            "mime_type": "text/plain",
            "version": 1,
            "user_id": 2
        },
        {
            "id": 2,
            "case_id": 1,
            "title": "Forensic Ledger & Bank Transfer Examination Report",
            "doc_type": "Forensic Report",
            "tags": "Forensics, Banking, Transaction Graph, Exhibit A",
            "content": """STATE FORENSIC SCIENCE LABORATORY - DIGITAL ANALYSIS DIVISION
EXHIBIT ANALYSIS REPORT - REF: FSL-CY-2026-901
Case: State v. Sterling Apex Logistics (CASE-2026-CR-0892)

Summary of Findings:
1. Hard Drive Serial: WDC-WD20EZAZ-00L9GB0 (2TB)
2. Bit-Stream Forensic Image SHA-256 Checksum: 8f4e2d3b91a2c5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0
3. Analysis reveals 14 encrypted spreadsheet files containing double-bookkeeping transactions dated between Aug 2025 and Jan 2026.
4. Cryptographic signature on outgoing wires matches Private Key held on USB Hardware Token seized from CFO residence.

Examiner: Dr. Cyrus Mistry, Chief Forensic Examiner (Govt. Certified)""",
            "filename": "FSL_Forensic_Report_Sterling.txt",
            "mime_type": "text/plain",
            "version": 1,
            "user_id": 2
        },
        {
            "id": 3,
            "case_id": 2,
            "title": "Quantum Ransomware Malware Memory Dump & IOC Signatures",
            "doc_type": "Evidence Media",
            "tags": "Malware, Ransomware, IOC, Memory Analysis, DarkShield",
            "content": """NATIONAL CYBER FORENSICS LAB - INCIDENT RESPONSE UNIT
CASE: Operation DarkShield (CASE-2026-FOR-0341)
INDICATORS OF COMPROMISE (IOC) & MEMORY DUMP AUDIT

File Artifact: memory_dump_server01.raw.enc
Target IP: 198.51.100.44:8443 (Tor Hidden Gateway C2)
Mutex: Global\\DarkShield_v4_Lock
Encrypted File Extension: .qntm26

Payload Hash Integrity:
SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Classification: Level-4 Controlled Cyber Evidence. Chain of custody strictly mandatory for judicial submission.""",
            "filename": "IOC_DarkShield_Malware_Dump.txt",
            "mime_type": "text/plain",
            "version": 1,
            "user_id": 2
        },
        {
            "id": 4,
            "case_id": 3,
            "title": "Confidential Patent Formula & Synthetic mRNA Lab Notebook",
            "doc_type": "Contract",
            "tags": "Patent, mRNA, Trade Secret, Novus Pharma, Protected",
            "content": """CONFIDENTIAL & PROPRIETARY LEGAL EXHIBIT
IN THE HIGH COURT OF JUDICATURE - COMMERCIAL DIVISION
Novus Pharma Ltd. vs. BioGenix Technologies (Suit No. 118/2026)

EXHIBIT P-4: Laboratory Synthesis Protocol & Lipid Nanoparticle Binding Assay
Date of Filing: 03-Feb-2026

Notice: This document contains classified trade secrets. Disclosure outside authorized legal representatives and judicial bench constitutes contempt of court under Court Protective Order Dated 15-Jan-2026.""",
            "filename": "Exhibit_P4_mRNA_Patent_Notebook.txt",
            "mime_type": "text/plain",
            "version": 1,
            "user_id": 3
        }
    ]

    for doc in raw_documents:
        # Write encrypted file into vault
        file_bytes = doc["content"].encode('utf-8')
        file_hash = compute_sha256(file_bytes)
        enc_bytes = encrypt_bytes(file_bytes)
        
        blob_filename = f"blob_doc_{doc['id']}_v1.enc"
        blob_path = VAULT_DIR / blob_filename
        with open(blob_path, "wb") as f:
            f.write(enc_bytes)

        # Insert document record
        cursor.execute(
            "INSERT INTO documents (id, case_id, title, current_version_id, tags, doc_type, is_archived, retention_flag, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (doc["id"], doc["case_id"], doc["title"], None, doc["tags"], doc["doc_type"], 0, "Active", doc["user_id"], now_iso)
        )

        # Insert version 1 record
        cursor.execute(
            """INSERT INTO document_versions (
                id, document_id, version_number, storage_path, sha256_hash, encrypted, size, mime_type, extracted_text, uploaded_by, uploaded_at, change_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (doc["id"], doc["id"], 1, str(blob_path), file_hash, 1, len(file_bytes), doc["mime_type"], doc["content"], doc["user_id"], now_iso, "Initial evidentiary ingestion & AES-256 encryption")
        )

        # Update current version pointer
        cursor.execute("UPDATE documents SET current_version_id = ? WHERE id = ?", (doc["id"], doc["id"]))

    # 7. Seed Initial Redactions
    redactions = [
        (1, 1, 1, 1, "PII_MASK", "Redact Suspect Bank Acc #", json.dumps({"x": 120, "y": 240, "width": 180, "height": 24, "text": "₹42.8 Crore"}), 2, now_iso),
        (2, 4, 1, 1, "CLASSIFIED", "Protected Trade Secret Formula", json.dumps({"x": 100, "y": 300, "width": 350, "height": 40, "text": "Lipid Nanoparticle Binding Assay"}), 3, now_iso),
    ]
    cursor.executemany(
        "INSERT INTO redactions (id, document_id, version_number, page_number, redaction_type, label, coordinates_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        redactions
    )

    # 8. Seed Initial Time-Limited Share Link
    share_token = "court-sec-share-8892-x7k9"
    expires_at = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
    cursor.execute(
        """INSERT INTO share_links (
            id, document_id, version_id, token, expires_at, created_by, watermark_text, max_views, views_count, is_active, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (1, 1, 1, share_token, expires_at, 2, "COURT SUBMISSION - HON'BLE BENCH 4 - STATE V. STERLING - VIEW ONLY", 100, 4, 1, now_iso)
    )

    # 9. Seed Chain of Custody (Audit Logs) with Cryptographic Hash Chaining
    # Genesis Block
    genesis_str = "GENESIS_BLOCK_SDDMS_2026_LEGAL_EVIDENCE_ROOT"
    prev_hash = compute_string_sha256(genesis_str)

    audit_events = [
        (1, 1, "Vikram Malhotra (Super Admin)", "Administrator", None, None, "SYSTEM_INIT", "127.0.0.1", "2026-08-20T09:00:00Z", "Secure Digital Document Management System initialized with FIPS/AES-256 encryption."),
        (2, 2, "Inspector Rajesh Verma", "Investigating Officer", 1, None, "CASE_CREATE", "192.168.1.102", "2026-08-20T09:15:00Z", "Created Case CASE-2026-CR-0892: State v. Sterling Apex Logistics."),
        (3, 2, "Inspector Rajesh Verma", "Investigating Officer", 1, 1, "DOCUMENT_UPLOAD", "192.168.1.102", "2026-08-20T09:30:00Z", "Ingested FIR No. 204/2026. Computed SHA-256 hash and encrypted with AES-256 Fernet."),
        (4, 2, "Inspector Rajesh Verma", "Investigating Officer", 1, 2, "DOCUMENT_UPLOAD", "192.168.1.102", "2026-08-20T10:00:00Z", "Ingested Forensic Ledger Report (FSL-CY-2026-901). Encrypted & indexed for full-text search."),
        (5, 3, "Adv. Ananya Sengupta (Senior Counsel)", "Legal Reviewer", 1, 1, "DOCUMENT_VIEW", "192.168.1.145", "2026-08-20T11:20:00Z", "Accessed FIR document for preliminary bail argument preparation."),
        (6, 2, "Inspector Rajesh Verma", "Investigating Officer", 1, 1, "SHARE_LINK_CREATE", "192.168.1.102", "2026-08-21T14:10:00Z", "Generated time-limited watermarked share token for judicial bench."),
        (7, 4, "Dr. Cyrus Mistry (Compliance Auditor)", "Auditor", 1, None, "CHAIN_INTEGRITY_VERIFY", "10.0.0.45", "2026-08-22T16:00:00Z", "Routine compliance check: Verified 100% cryptographic continuity of audit hash chain."),
        (8, 2, "Inspector Rajesh Verma", "Investigating Officer", 1, 1, "REDACTION_APPLIED", "192.168.1.102", "2026-08-23T10:45:00Z", "Applied PII redaction mask on sensitive financial figures before court submission.")
    ]

    for ev in audit_events:
        ev_id, u_id, u_name, u_role, c_id, d_id, action, ip, ts, details = ev
        # Calculate current entry hash chaining with prev_hash
        entry_payload = f"{prev_hash}|{u_id}|{c_id}|{d_id}|{action}|{ip}|{ts}|{details}"
        entry_hash = compute_string_sha256(entry_payload)
        
        cursor.execute(
            """INSERT INTO audit_logs (
                id, user_id, user_name, user_role, case_id, document_id, action, ip_address, timestamp, details, prev_entry_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ev_id, u_id, u_name, u_role, c_id, d_id, action, ip, ts, details, prev_hash, entry_hash)
        )
        prev_hash = entry_hash

    # 10. Seed Sample Security Anomaly Logs
    anomalies = [
        (1, 5, "viewer@sddms.internal", "UNAUTHORIZED_ACCESS_ATTEMPT", "LOW", "Attempted to access restricted Case CASE-2026-FOR-0341 without ethical wall permission grant.", "192.168.1.189", "2026-08-24T11:15:00Z", 1),
        (2, None, "unknown@malicious.bot", "RAPID_FAILED_LOGINS", "HIGH", "4 consecutive failed login attempts detected within 30 seconds from external IP 203.0.113.88.", "203.0.113.88", "2026-08-25T03:22:00Z", 0)
    ]
    cursor.executemany(
        "INSERT INTO anomaly_alerts (id, user_id, user_email, event_type, severity, details, ip_address, created_at, is_resolved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        anomalies
    )

    conn.commit()
    conn.close()
