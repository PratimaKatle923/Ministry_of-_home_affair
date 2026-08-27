import os
from pathlib import Path

# Base directories
BASE_DIR = Path(__file__).resolve().parent.parent.parent
VAULT_DIR = BASE_DIR / "vault"
CERTIFICATES_DIR = BASE_DIR / "vault" / "certificates"
DB_PATH = BASE_DIR / "sddms.db"

# Ensure storage directories exist
VAULT_DIR.mkdir(parents=True, exist_ok=True)
CERTIFICATES_DIR.mkdir(parents=True, exist_ok=True)

# Security Configuration
SECRET_KEY = os.environ.get("SDDMS_SECRET_KEY", "sddms-super-secret-cryptographic-master-key-2026-cjis-iso27001")
MASTER_ENCRYPTION_KEY = os.environ.get("SDDMS_MASTER_ENCRYPTION_KEY", "w0kE5L7F8sXQ2gH4fN9pRtV1yB3zC5aD7eG9iJ1lM3o=")  # 32 url-safe base64 bytes for Fernet/AES-256
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 8  # 8 hours
REFRESH_TOKEN_EXPIRE_DAYS = 7

# Compliance & Retention Defaults (in years)
RETENTION_POLICIES = {
    "criminal": 10,
    "civil": 7,
    "investigation": 5,
    "forensics": 15,
    "general": 3,
}

# Max upload size: 50 MB
MAX_UPLOAD_SIZE = 50 * 1024 * 1024
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".txt", ".docx", ".xlsx", ".csv", ".json", ".log"}
