import os
from datetime import datetime, timedelta, timezone
from typing import Callable

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .database import db_session


JWT_SECRET = os.getenv("RBAC_JWT_SECRET", "course-project-secret-change-me")
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 120
bearer_scheme = HTTPBearer(auto_error=False)


def create_access_token(user_id: int, username: str) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    payload = {"sub": str(user_id), "username": username, "exp": expires}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="请先登录",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
        )
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="登录凭证无效或已过期",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    with db_session() as connection:
        user = connection.execute(
            "SELECT id, username, full_name, email, department_id, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not user or not user["is_active"]:
            raise HTTPException(status_code=401, detail="用户不存在或已停用")
        return dict(user)


def require_permission(code: str) -> Callable:
    def dependency(current_user: dict = Depends(get_current_user)) -> dict:
        with db_session() as connection:
            allowed = connection.execute(
                """
                SELECT 1
                FROM user_roles ur
                JOIN role_permissions rp ON rp.role_id = ur.role_id
                JOIN permissions p ON p.id = rp.permission_id
                WHERE ur.user_id = ? AND p.code = ?
                LIMIT 1
                """,
                (current_user["id"], code),
            ).fetchone()
        if not allowed:
            raise HTTPException(status_code=403, detail=f"缺少权限：{code}")
        return current_user

    return dependency


def get_user_roles_and_permissions(user_id: int) -> tuple[list[dict], list[str]]:
    with db_session() as connection:
        roles = [
            dict(row)
            for row in connection.execute(
                """
                SELECT r.id, r.name, r.description
                FROM roles r
                JOIN user_roles ur ON ur.role_id = r.id
                WHERE ur.user_id = ?
                ORDER BY r.id
                """,
                (user_id,),
            ).fetchall()
        ]
        permissions = [
            row["code"]
            for row in connection.execute(
                """
                SELECT DISTINCT p.code
                FROM permissions p
                JOIN role_permissions rp ON rp.permission_id = p.id
                JOIN user_roles ur ON ur.role_id = rp.role_id
                WHERE ur.user_id = ?
                ORDER BY p.code
                """,
                (user_id,),
            ).fetchall()
        ]
    return roles, permissions

