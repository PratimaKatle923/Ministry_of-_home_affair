from fastapi import APIRouter, HTTPException, Depends, Query
from typing import Optional, List, Dict, Any

from app.api.deps import get_current_user
from app.services.document_service import search_documents
from app.services.case_service import get_user_accessible_case_ids

router = APIRouter(prefix="/api/search", tags=["Search & OCR Retrieval"])

@router.get("")
def search_repository(
    q: str = Query("", description="Search keywords across titles, tags, OCR extracted text"),
    case_id: Optional[int] = Query(None),
    doc_type: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """
    Search legal evidence repository:
    Performs full-text search across document metadata, tags, and OCR extracted content
    with strict Ethical Wall enforcement.
    """
    allowed_cases = get_user_accessible_case_ids(current_user["id"], current_user["role_name"])
    return search_documents(
        query=q,
        case_id=case_id,
        doc_type=doc_type,
        allowed_case_ids=allowed_cases
    )
