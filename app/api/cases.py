from fastapi import APIRouter, HTTPException, Depends, Request, status
from pydantic import BaseModel
from typing import Optional, List, Dict, Any

from app.api.deps import get_current_user, get_client_ip, require_roles
from app.services.case_service import list_cases, get_case_by_id, create_case, grant_case_access
from app.services.compliance_service import record_anomaly

router = APIRouter(prefix="/api/cases", tags=["Case / Matter Management"])

class CaseCreateRequest(BaseModel):
    case_number: str
    title: str
    case_type: str  # Criminal, Civil, Investigation, Forensics
    description: str
    assigned_officers: List[str]
    retention_years: int = 7

class CaseAccessGrantRequest(BaseModel):
    user_id: int
    access_level: str  # Owner, Read-Write, Read-Only


@router.get("")
def get_cases(
    status: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """List all cases accessible to user under Ethical Wall isolation."""
    return list_cases(
        user_id=current_user["id"],
        user_role=current_user["role_name"],
        status_filter=status
    )


@router.post("")
def create_new_case(
    req: CaseCreateRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer"))
):
    """Create a new legal case/matter with metadata and automatic ownership assignment."""
    ip = get_client_ip(request)
    try:
        new_case = create_case(
            case_number=req.case_number,
            title=req.title,
            case_type=req.case_type,
            description=req.description,
            assigned_officers=req.assigned_officers,
            retention_years=req.retention_years,
            user_id=current_user["id"],
            user_name=current_user["name"],
            user_role=current_user["role_name"],
            ip_address=ip
        )
        return new_case
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Case creation failed: {str(e)}")


@router.get("/{case_id}")
def get_single_case(
    case_id: int,
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get single case details with its evidence documents and ACL matrix."""
    ip = get_client_ip(request)
    case_data = get_case_by_id(
        case_id=case_id,
        user_id=current_user["id"],
        user_role=current_user["role_name"]
    )
    if not case_data:
        # Ethical wall violation or not found
        record_anomaly(
            event_type="ETHICAL_WALL_UNAUTHORIZED_ACCESS",
            severity="LOW",
            details=f"User '{current_user['email']}' ({current_user['role_name']}) attempted unauthorized access to Case #{case_id}.",
            user_id=current_user["id"],
            user_email=current_user["email"],
            ip_address=ip
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found or access restricted under Ethical Wall policy."
        )
    return case_data


@router.post("/{case_id}/access")
def update_case_access(
    case_id: int,
    req: CaseAccessGrantRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("Administrator", "Investigating Officer", "Legal Reviewer"))
):
    """Grant or modify case permissions (Ethical Wall ACL management)."""
    ip = get_client_ip(request)
    # Check if case exists and user has rights
    case_data = get_case_by_id(case_id, current_user["id"], current_user["role_name"])
    if not case_data and current_user["role_name"] != "Administrator":
        raise HTTPException(status_code=403, detail="Cannot manage permissions for a restricted case.")

    return grant_case_access(
        case_id=case_id,
        target_user_id=req.user_id,
        access_level=req.access_level,
        granter_id=current_user["id"],
        granter_name=current_user["name"],
        granter_role=current_user["role_name"],
        ip_address=ip
    )
