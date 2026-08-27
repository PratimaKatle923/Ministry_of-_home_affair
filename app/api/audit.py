from fastapi import APIRouter, HTTPException, Depends, Request
from typing import Optional, List, Dict, Any

from app.api.deps import get_current_user, require_roles
from app.services.audit_service import get_audit_trail, verify_chain_integrity, log_audit_event

router = APIRouter(prefix="/api/audit", tags=["Chain of Custody & Tamper-Evident Audit"])

@router.get("/logs")
def get_audit_logs(
    limit: int = 100,
    case_id: Optional[int] = None,
    document_id: Optional[int] = None,
    action: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Retrieve immutable, timestamped audit log events for chain of custody inspection."""
    return get_audit_trail(
        limit=limit,
        case_id=case_id,
        document_id=document_id,
        action=action
    )


@router.get("/verify-chain")
def verify_hash_chain(current_user: Dict[str, Any] = Depends(get_current_user)):
    """
    On-Demand Cryptographic Chain Verification.
    Recalculates every SHA-256 block hash from the Genesis root to confirm 100% tamper-evident integrity.
    """
    result = verify_chain_integrity()
    return result
