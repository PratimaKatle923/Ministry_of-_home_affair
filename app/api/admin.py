from fastapi import APIRouter, HTTPException, Depends, Request
from typing import Dict, Any, List

from app.api.deps import get_current_user, require_roles
from app.services.compliance_service import (
    get_system_metrics, list_anomalies, resolve_anomaly, run_retention_policy_check
)
from app.db.database import get_db_connection

router = APIRouter(prefix="/api/admin", tags=["Admin & Compliance Dashboard"])

@router.get("/metrics")
def get_dashboard_metrics(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Retrieve security health metrics, vault encryption storage stats, and audit chain state."""
    return get_system_metrics()


@router.get("/anomalies")
def get_security_anomalies(
    limit: int = 50,
    admin_user: Dict[str, Any] = Depends(require_roles("Administrator", "Auditor"))
):
    """List detected security anomalies and brute-force/unauthorized intrusion alerts."""
    return list_anomalies(limit=limit)


@router.post("/anomalies/{anomaly_id}/resolve")
def resolve_security_alert(
    anomaly_id: int,
    admin_user: Dict[str, Any] = Depends(require_roles("Administrator"))
):
    """Mark an anomaly alert as investigated and resolved."""
    success = resolve_anomaly(
        anomaly_id=anomaly_id,
        user_id=admin_user["id"],
        user_name=admin_user["name"],
        user_role=admin_user["role_name"]
    )
    return {"status": "RESOLVED", "anomaly_id": anomaly_id}


@router.post("/retention/run")
def execute_retention_audit(
    admin_user: Dict[str, Any] = Depends(require_roles("Administrator", "Auditor"))
):
    """Trigger statutory retention policy evaluation across all stored legal matters."""
    result = run_retention_policy_check(
        user_id=admin_user["id"],
        user_name=admin_user["name"],
        user_role=admin_user["role_name"]
    )
    return result


@router.get("/retention/policies")
def get_retention_policies(current_user: Dict[str, Any] = Depends(get_current_user)):
    """List active retention rules by case type."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM retention_policies ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]
