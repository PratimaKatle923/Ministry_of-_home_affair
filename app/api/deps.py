from fastapi import Depends, HTTPException, status, Header, Request
from typing import Optional, Dict, Any
from app.core.security import decode_access_token
from app.db.database import get_db_connection

def get_client_ip(request: Request) -> str:
    """Extract client IP address from request headers or client socket."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None)
) -> Dict[str, Any]:
    """Extract and validate current authenticated user from Bearer token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token missing or invalid format.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    token = authorization.split(" ")[1]
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has expired or is invalid.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject.")

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.id, u.name, u.email, u.role_id, u.mfa_enabled, u.is_active,
               r.name as role_name, r.permission_set
        FROM users u
        JOIN roles r ON u.role_id = r.id
        WHERE u.id = ?
    """, (user_id,))
    user = cursor.fetchone()
    conn.close()

    if not user or not user["is_active"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account inactive or not found.")

    return dict(user)


def require_roles(*allowed_roles: str):
    """Role-Based Access Control (RBAC) dependency factory."""
    def role_checker(current_user: Dict[str, Any] = Depends(get_current_user)):
        if current_user["role_name"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Role '{current_user['role_name']}' lacks permission for this operation. Required: {', '.join(allowed_roles)}"
            )
        return current_user
    return role_checker
