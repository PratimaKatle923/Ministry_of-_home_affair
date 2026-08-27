from fastapi import APIRouter, HTTPException, Depends, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional, Dict, Any
import io

from app.api.deps import get_current_user, get_client_ip, require_roles
from app.services.share_service import (
    create_share_link, validate_share_token, generate_court_integrity_certificate
)
from app.services.document_service import get_decrypted_document_bytes

router = APIRouter(prefix="/api/share", tags=["Secure Sharing & Court Integrity Exports"])

class ShareCreateRequest(BaseModel):
    document_id: int
    version_id: Optional[int] = None
    watermark_text: str = "CONFIDENTIAL - COURT SUBMISSION - VIEW ONLY"
    duration_hours: int = 48
    max_views: int = 50


@router.post("/create")
def generate_share_token_link(
    req: ShareCreateRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer"))
):
    """Generate time-limited, watermarked view-only link for judicial bench or counsel."""
    ip = get_client_ip(request)
    try:
        share = create_share_link(
            document_id=req.document_id,
            version_id=req.version_id,
            watermark_text=req.watermark_text,
            duration_hours=req.duration_hours,
            max_views=req.max_views,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip
        )
        return share
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/view/{token}")
def view_shared_document(token: str, request: Request):
    """
    Public View-Only Portal for external counsel or court with dynamic watermarking.
    Enforces time expiry and max view counts while recording external access in audit log.
    """
    ip = get_client_ip(request)
    try:
        share = validate_share_token(token, ip_address=ip)
        decrypted_bytes, filename, mime_type, sha256_hash = get_decrypted_document_bytes(
            document_id=share["document_id"],
            version_number=share.get("version_id"),
            audit_action="EXTERNAL_SHARE_VIEW",
            ip_address=ip
        )
        
        is_text = "text" in mime_type or filename.endswith(('.txt', '.log', '.csv', '.json'))
        content_text = decrypted_bytes.decode('utf-8', errors='ignore') if is_text else None

        return {
            "document_title": share["doc_title"],
            "case_number": share["case_number"],
            "doc_type": share["doc_type"],
            "watermark_text": share["watermark_text"],
            "expires_at": share["expires_at"],
            "views_remaining": max(0, share["max_views"] - share["views_count"]),
            "is_text": is_text,
            "content_text": content_text,
            "filename": filename,
            "sha256_hash": sha256_hash
        }
    except ValueError as ve:
        raise HTTPException(status_code=403, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/certificate/{doc_id}")
def download_integrity_certificate(
    doc_id: int,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer", "Auditor"))
):
    """
    Generate and download an official Court-Admissible Cryptographic Integrity Certificate (PDF).
    Features SHA-256 fingerprint, AES-256 encryption status, digital signature, and chain of custody log.
    """
    ip = get_client_ip(request)
    try:
        pdf_bytes, filename = generate_court_integrity_certificate(
            document_id=doc_id,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip
        )
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
