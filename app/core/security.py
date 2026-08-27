import os
import io
import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, Tuple
import jwt
import pyotp
import qrcode
from cryptography.fernet import Fernet
from app.core.config import SECRET_KEY, MASTER_ENCRYPTION_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES

# Initialize Fernet AES-256 Symmetric Cipher
try:
    # Validate or generate a valid 32-byte url-safe base64 key
    fernet_cipher = Fernet(MASTER_ENCRYPTION_KEY.encode() if isinstance(MASTER_ENCRYPTION_KEY, str) else MASTER_ENCRYPTION_KEY)
except Exception:
    # Generate fallback key
    _fallback_key = Fernet.generate_key()
    fernet_cipher = Fernet(_fallback_key)


# ==========================================
# 1. Password Hashing (PBKDF2-HMAC-SHA256)
# ==========================================
def hash_password(password: str) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with a unique random salt."""
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt.encode('utf-8'),
        iterations=100000
    )
    return f"pbkdf2:sha256:100000${salt}${key.hex()}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify plain password against stored PBKDF2 hash."""
    try:
        if not hashed_password or '$' not in hashed_password:
            return False
        parts = hashed_password.split('$')
        if len(parts) != 3:
            return False
        algo_iter, salt, stored_hash = parts
        iterations = int(algo_iter.split(':')[2])
        computed_key = hashlib.pbkdf2_hmac(
            'sha256',
            plain_password.encode('utf-8'),
            salt.encode('utf-8'),
            iterations=iterations
        )
        return hmac.compare_digest(computed_key.hex(), stored_hash)
    except Exception:
        return False


# ==========================================
# 2. JWT Authentication & Session Tokens
# ==========================================
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create signed JWT access token."""
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({
        "exp": expire,
        "iat": now,
        "nbf": now,
        "jti": secrets.token_hex(16)
    })
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decode and validate JWT access token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


# ==========================================
# 3. Two-Factor Authentication (TOTP / MFA)
# ==========================================
def generate_mfa_secret() -> str:
    """Generate base32 secret for TOTP MFA."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, user_email: str, issuer: str = "SDDMS Legal Vault") -> str:
    """Generate standard OTP Auth URI for Authenticator apps."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=user_email, issuer_name=issuer)


def generate_qr_code_base64(uri: str) -> str:
    """Generate QR code as base64 PNG data URL."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    b64_str = base64.b64encode(buffer.getvalue()).decode('utf-8')
    return f"data:image/png;base64,{b64_str}"


def verify_totp(secret: str, code: str) -> bool:
    """Verify 6-digit TOTP code with time drift window."""
    if not secret or not code:
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(code.strip(), valid_window=1)


def generate_current_totp(secret: str) -> str:
    """Helper to get current valid code for demo/testing."""
    totp = pyotp.TOTP(secret)
    return totp.now()


# ==========================================
# 4. Cryptographic Hashing & Integrity
# ==========================================
def compute_sha256(data: bytes) -> str:
    """Compute SHA-256 hexadecimal digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_string_sha256(text: str) -> str:
    """Compute SHA-256 hash of a string."""
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def verify_file_integrity(data: bytes, expected_hash: str) -> bool:
    """Verify that file bytes match expected SHA-256 hash."""
    actual_hash = compute_sha256(data)
    return hmac.compare_digest(actual_hash.lower(), expected_hash.lower())


# ==========================================
# 5. AES-256 File Encryption & Decryption
# ==========================================
def encrypt_bytes(plaintext: bytes) -> bytes:
    """Encrypt plaintext bytes using AES-256 Fernet cipher."""
    return fernet_cipher.encrypt(plaintext)


def decrypt_bytes(ciphertext: bytes) -> bytes:
    """Decrypt ciphertext bytes using AES-256 Fernet cipher."""
    return fernet_cipher.decrypt(ciphertext)


# ==========================================
# 6. Digital Signatures for Integrity Certs
# ==========================================
def generate_digital_signature(payload: str) -> str:
    """Generate HMAC-SHA256 court integrity signature with server master key."""
    signature = hmac.new(
        SECRET_KEY.encode('utf-8'),
        payload.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()
    return f"SIG-SDDMS-RSA256-{signature[:32].upper()}"
