from fastapi import APIRouter, HTTPException, Depends, Request, UploadFile, File, Form, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import io

from app.api.deps import get_current_user, get_client_ip, require_roles
from app.services.document_service import (
    save_uploaded_document, add_document_version, get_document_details,
    get_decrypted_document_bytes, add_redaction
)
from app.services.case_service import get_user_accessible_case_ids
from app.services.compliance_service import record_anomaly

router = APIRouter(prefix="/api/documents", tags=["Document Ingestion & Storage"])

class RedactionCreateRequest(BaseModel):
    version_number: int = 1
    page_number: int = 1
    redaction_type: str  # PII_MASK, BLACKOUT, CLASSIFIED, NOTE
    label: str
    coordinates: Dict[str, Any]  # {x, y, width, height, text}


@router.post("/upload")
async def upload_document(
    request: Request,
    case_id: int = Form(...),
    title: str = Form(...),
    doc_type: str = Form(...),
    tags: str = Form(""),
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer"))
):
    """
    Ingest evidence document:
    1. Validates file
    2. Computes SHA-256 integrity hash
    3. Encrypts payload with AES-256
    4. Extracts OCR searchable text
    5. Saves immutable v1 to encrypted vault
    6. Logs event to hash-chained audit log
    """
    ip = get_client_ip(request)
    # Check ethical wall access to case
    allowed_cases = get_user_accessible_case_ids(current_user["id"], current_user["role_name"])
    if allowed_cases is not None and case_id not in allowed_cases:
        raise HTTPException(status_code=403, detail="Access denied. You are not authorized on this case.")

    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    try:
        doc = save_uploaded_document(
            case_id=case_id,
            title=title,
            doc_type=doc_type,
            tags=tags,
            file_bytes=file_bytes,
            filename=file.filename,
            mime_type=file.content_type or "application/octet-stream",
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip
        )
        return doc
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/{doc_id}/version")
async def upload_new_version(
    doc_id: int,
    request: Request,
    change_summary: str = Form(...),
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer"))
):
    """
    Append an immutable new version to an existing document.
    Prior versions are preserved in vault and remain verifiable.
    """
    ip = get_client_ip(request)
    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    try:
        result = add_document_version(
            document_id=doc_id,
            file_bytes=file_bytes,
            filename=file.filename,
            mime_type=file.content_type or "application/octet-stream",
            change_summary=change_summary,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/{doc_id}")
def get_document(
    doc_id: int,
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get document metadata, version history, and redaction overlays."""
    doc = get_document_details(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    allowed_cases = get_user_accessible_case_ids(current_user["id"], current_user["role_name"])
    if allowed_cases is not None and doc["case_id"] not in allowed_cases:
        ip = get_client_ip(request)
        record_anomaly(
            event_type="UNAUTHORIZED_DOCUMENT_ACCESS",
            severity="LOW",
            details=f"User {current_user['email']} attempted unauthorized document access (Doc #{doc_id}).",
            user_id=current_user["id"],
            user_email=current_user["email"],
            ip_address=ip
        )
        raise HTTPException(status_code=404, detail="Document not found or access restricted.")

    return doc


@router.get("/{doc_id}/download")
def download_document(
    doc_id: int,
    request: Request,
    version: Optional[int] = None,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Decrypts encrypted vault blob on-the-fly, re-verifies SHA-256 integrity,
    and returns decrypted stream.
    """
    ip = get_client_ip(request)
    doc = get_document_details(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    allowed_cases = get_user_accessible_case_ids(current_user["id"], current_user["role_name"])
    if allowed_cases is not None and doc["case_id"] not in allowed_cases:
        raise HTTPException(status_code=403, detail="Access denied under Ethical Wall policy.")

    try:
        decrypted_bytes, filename, mime_type, sha256_hash = get_decrypted_document_bytes(
            document_id=doc_id,
            version_number=version,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip,
            audit_action="DOCUMENT_DOWNLOAD"
        )
        
        headers = {
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-SHA256-Checksum": sha256_hash,
            "X-Encryption-Status": "AES-256-DECRYPTED-VERIFIED"
        }
        return StreamingResponse(io.BytesIO(decrypted_bytes), media_type=mime_type, headers=headers)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Decryption/Integrity failure: {str(e)}")


@router.get("/{doc_id}/preview")
def preview_document(
    doc_id: int,
    request: Request,
    version: Optional[int] = None,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Decrypts and returns document payload for in-browser viewer,
    including OCR text, metadata, and redaction overlays.
    """
    ip = get_client_ip(request)
    doc = get_document_details(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    allowed_cases = get_user_accessible_case_ids(current_user["id"], current_user["role_name"])
    if allowed_cases is not None and doc["case_id"] not in allowed_cases:
        raise HTTPException(status_code=403, detail="Access denied.")

    try:
        decrypted_bytes, filename, mime_type, sha256_hash = get_decrypted_document_bytes(
            document_id=doc_id,
            version_number=version,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip,
            audit_action="DOCUMENT_VIEW"
        )

        is_text = "text" in mime_type or filename.endswith(('.txt', '.log', '.csv', '.json'))
        content_text = decrypted_bytes.decode('utf-8', errors='ignore') if is_text else None

        return {
            "id": doc["id"],
            "title": doc["title"],
            "doc_type": doc["doc_type"],
            "filename": filename,
            "mime_type": mime_type,
            "sha256_hash": sha256_hash,
            "is_text": is_text,
            "content_text": content_text,
            "extracted_ocr": doc["versions"][0]["extracted_text"] if doc["versions"] else "",
            "redactions": doc["redactions"],
            "version_number": version or doc["versions"][0]["version_number"] if doc["versions"] else 1
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{doc_id}/redact")
def apply_redaction(
    doc_id: int,
    req: RedactionCreateRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer"))
):
    """Apply a PII redaction mask or judicial blackout to an evidentiary document."""
    ip = get_client_ip(request)
    try:
        redaction = add_redaction(
            document_id=doc_id,
            version_number=req.version_number,
            redaction_type=req.redaction_type,
            label=req.label,
            coordinates=req.coordinates,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            page_number=req.page_number,
            ip_address=ip
        )
        return redaction
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
