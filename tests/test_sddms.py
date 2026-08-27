import pytest
import os
import io
from fastapi.testclient import TestClient
from app.main import app
from app.db.database import init_db, seed_initial_data
from app.core.security import (
    hash_password, verify_password, create_access_token, decode_access_token,
    generate_mfa_secret, verify_totp, generate_current_totp,
    encrypt_bytes, decrypt_bytes, compute_sha256, verify_file_integrity
)
from app.services.audit_service import verify_chain_integrity, log_audit_event, get_audit_trail
from app.services.document_service import (
    save_uploaded_document, add_document_version, get_decrypted_document_bytes
)
from app.services.case_service import get_user_accessible_case_ids, list_cases, get_case_by_id
from app.services.compliance_service import get_system_metrics, run_retention_policy_check
from app.services.share_service import generate_court_integrity_certificate

# Ensure DB is initialized and seeded for test suite
init_db()
seed_initial_data()

client = TestClient(app)

def test_system_health():
    """Verify system health endpoint and startup initialization."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "HEALTHY"
    assert data["fips_compliant"] is True


def test_password_and_jwt_security():
    """Verify PBKDF2 password hashing and JWT token lifecycle."""
    pw = "Confidential@2026"
    pw_hash = hash_password(pw)
    assert verify_password(pw, pw_hash) is True
    assert verify_password("WrongPassword", pw_hash) is False

    # JWT Token
    token = create_access_token({"sub": "1", "role": "Administrator"})
    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == "1"
    assert payload["role"] == "Administrator"


def test_totp_mfa():
    """Verify TOTP MFA secret generation and code verification."""
    secret = generate_mfa_secret()
    assert len(secret) == 16 or len(secret) == 32
    code = generate_current_totp(secret)
    assert verify_totp(secret, code) is True
    assert verify_totp(secret, "999999") is False


def test_aes_encryption_and_sha256_integrity():
    """Verify AES-256 Fernet symmetric encryption and SHA-256 integrity verification."""
    raw_evidence = b"CRITICAL FORENSIC EVIDENCE: Bit-stream disk dump matching suspect hash."
    sha256 = compute_sha256(raw_evidence)
    encrypted = encrypt_bytes(raw_evidence)
    assert encrypted != raw_evidence
    
    decrypted = decrypt_bytes(encrypted)
    assert decrypted == raw_evidence
    assert verify_file_integrity(decrypted, sha256) is True


def test_audit_log_hash_chain_integrity():
    """Verify append-only hash-chained digital chain of custody."""
    verification = verify_chain_integrity()
    assert verification["verified"] is True
    assert verification["status"] == "VALID"
    assert verification["total_records"] >= 8


def test_ethical_wall_isolation():
    """Verify that ethical walls prevent unauthorized users from viewing restricted cases."""
    # Investigator (user 2) has access to Case 1 and Case 2, but NOT Case 3 (Novus Pharma)
    case_ids = get_user_accessible_case_ids(user_id=2, user_role="Investigating Officer")
    assert 1 in case_ids
    assert 2 in case_ids
    assert 3 not in case_ids  # Ethical wall check

    # Attempting to fetch restricted Case 3 as user 2 returns None
    restricted = get_case_by_id(case_id=3, user_id=2, user_role="Investigating Officer")
    assert restricted is None

    # Legal Reviewer (user 3) has access to Case 3
    counsel_case = get_case_by_id(case_id=3, user_id=3, user_role="Legal Reviewer")
    assert counsel_case is not None
    assert counsel_case["case_number"] == "CASE-2026-CV-0118"


def test_document_ingestion_and_decryption_pipeline():
    """Verify document upload, AES-256 storage, and integrity-verified download."""
    evidence_text = b"POLICE SEIZURE MEMO: Seized Ledger Ledger_A.db from suspect premises."
    doc = save_uploaded_document(
        case_id=1,
        title="Test Seizure Memo 2026",
        doc_type="FIR",
        tags="Test, Seizure",
        file_bytes=evidence_text,
        filename="Seizure_Memo.txt",
        mime_type="text/plain",
        user_id=2,
        user_name="Inspector Rajesh Verma",
        user_role="Investigating Officer"
    )
    assert doc["id"] > 0
    assert doc["encrypted"] is True

    # Decrypt and verify
    decrypted_bytes, filename, mime, sha = get_decrypted_document_bytes(
        document_id=doc["id"],
        user_id=2,
        user_name="Inspector Rajesh Verma",
        user_role="Investigating Officer"
    )
    assert decrypted_bytes == evidence_text
    assert sha == doc["sha256_hash"]


def test_document_versioning():
    """Verify immutable versioning (v1 -> v2) preserves history."""
    v1_bytes = b"Initial witness statement draft."
    doc = save_uploaded_document(
        case_id=1,
        title="Witness Statement - Mr. Sharma",
        doc_type="Affidavit",
        tags="Witness",
        file_bytes=v1_bytes,
        filename="Witness_Sharma_v1.txt",
        mime_type="text/plain",
        user_id=2,
        user_name="Inspector Rajesh Verma",
        user_role="Investigating Officer"
    )

    v2_bytes = b"Supplemental witness statement with notarized seal."
    v2 = add_document_version(
        document_id=doc["id"],
        file_bytes=v2_bytes,
        filename="Witness_Sharma_v2.txt",
        mime_type="text/plain",
        change_summary="Added notarized judicial seal",
        user_id=2,
        user_name="Inspector Rajesh Verma",
        user_role="Investigating Officer"
    )
    assert v2["version_number"] == 2
    assert v2["sha256_hash"] != doc["sha256_hash"]

    # Verify both v1 and v2 can be retrieved independently
    v1_retrieved, _, _, _ = get_decrypted_document_bytes(doc["id"], version_number=1)
    v2_retrieved, _, _, _ = get_decrypted_document_bytes(doc["id"], version_number=2)
    assert v1_retrieved == v1_bytes
    assert v2_retrieved == v2_bytes


def test_court_integrity_certificate_generation():
    """Verify generation of official Court-Admissible Cryptographic Certificate."""
    pdf_bytes, filename = generate_court_integrity_certificate(
        document_id=1,
        user_id=1,
        user_name="Vikram Malhotra",
        user_role="Administrator"
    )
    assert len(pdf_bytes) > 500
    assert filename.startswith("Integrity_Certificate_Doc_1_")
    assert filename.endswith(".pdf")
    # PDF magic header
    assert pdf_bytes.startswith(b"%PDF")


def test_quick_switch_and_rbac_endpoints():
    """Test role switching API endpoint and RBAC authorization headers."""
    response = client.post("/api/auth/quick-switch", json={"role_name": "Investigating Officer"})
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    token = data["access_token"]
    assert data["user"]["role_name"] == "Investigating Officer"

    # Authorized call
    cases_res = client.get("/api/cases", headers={"Authorization": f"Bearer {token}"})
    assert cases_res.status_code == 200
