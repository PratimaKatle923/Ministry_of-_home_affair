# Secure Digital Document Management System (SDDMS)
### For Legal and Investigation Records — Full-Stack Python Application

A full-stack, evidence-grade document repository engineered for law enforcement agencies, prosecutor offices, judicial benches, and legal departments. SDDMS implements end-to-end cryptographic confidentiality, tamper-evident digital chain of custody, fine-grained ethical walls, immutable versioning, OCR text extraction, watermarked external sharing, and court integrity certificate generation.

---

## Key Architectural Highlights

1. **Matter-Centric & Ethical Wall Architecture**:
   - Case-based grouping of FIRs, chargesheets, forensic reports, affidavits, and evidentiary media.
   - Strict default-deny access separation (users without explicit case permission cannot view or search the case).
2. **Confidentiality & Cryptography at Rest**:
   - **AES-256 (Fernet)** symmetric encryption of all document blobs before writing to disk (`vault/`).
   - Isolated master key custody separate from database metadata.
3. **Integrity & Checksums**:
   - Automatic **SHA-256** checksum calculated on ingestion and re-verified on every download/view.
4. **Append-Only Digital Chain of Custody (Hash Chaining)**:
   - Every read, write, share, download, redaction, and permission change is recorded in an immutable audit ledger.
   - Centralized blockchain-style hash chaining: each entry stores `entry_hash = SHA256(prev_entry_hash || payload)`.
   - On-demand **Mathematical Chain Verifier** detects any historical log modification or insertion.
5. **Document Versioning & OCR Search**:
   - Re-uploads create new immutable version records (`v1`, `v2`, `v3`...) without overwriting earlier evidence.
   - OCR/text parsing enables instant full-text search across titles, tags, and extracted document text.
6. **Watermarked Sharing & Court Integrity Certificates**:
   - Time-limited, view-capped public sharing links with dynamic diagonal watermarks.
   - Generates official **Court-Admissible Digital Integrity Certificates (PDF)** featuring SHA-256 fingerprints, encryption status, and digital signatures.
7. **Compliance & Anomaly Detection**:
   - Automated detection of brute-force logins, rapid failed MFA attempts, and unauthorized access.
   - Statutory retention policy evaluator that auto-flags cases/documents based on retention schedules (Criminal: 10y, Forensics: 15y, Civil: 7y).

---

## Technology Stack

- **Backend**: Python 3.14, FastAPI, Uvicorn, SQLite (WAL mode) / PostgreSQL compatible
- **Cryptography & Security**: Python `cryptography` (AES-256 Fernet), `hashlib` (SHA-256), `PyJWT` (Tokens), `pyotp` (TOTP MFA), `qrcode` (MFA Setup)
- **Document Processing**: `pypdf`, `Pillow`, `reportlab` (PDF Certificate Generation)
- **Frontend**: Modern Cyber-Legal SPA (Vanilla CSS/JS, Glassmorphic dark UI, Google Fonts: Inter & JetBrains Mono)
- **Testing**: `pytest`, `httpx`

---

## Quick Start & Running Locally

### 1. Run the Application
```powershell
py run.py
```
The server will start at: **`http://127.0.0.1:8000`**

### 2. Interactive Swagger / OpenAPI Docs
Visit **`http://127.0.0.1:8000/docs`** for the complete REST API documentation.

### 3. Run Automated Tests
```powershell
py -m pytest tests/test_sddms.py -v
```

---

## Pre-Seeded Demonstration Accounts

All accounts are pre-configured with the default password: **`LegalSecure@2026`**

| Role | Name | Email | Permissions / Scope |
|---|---|---|---|
| **Administrator** | Vikram Malhotra | `admin@sddms.internal` | Full system governance, audit verification, user provisioning |
| **Investigating Officer** | Insp. Rajesh Verma | `investigator@sddms.internal` | Case creation, evidence upload, redactions (Case 1 & 2) |
| **Legal Reviewer** | Adv. Ananya Sengupta | `legal@sddms.internal` | Senior Counsel review, redaction approval, court exports (Case 1 & 3) |
| **Auditor** | Dr. Cyrus Mistry | `auditor@sddms.internal` | Independent compliance audit, tamper-evidence inspection |
| **Read-only Viewer** | Pooja Sharma | `viewer@sddms.internal` | Court registrar read-only access on assigned matters |

> **Evaluator Tip**: Use the **Role Switcher** in the top navigation bar to test role permissions and Ethical Wall isolation in real time!
