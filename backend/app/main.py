from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .database import db_session, init_db, verify_password
from .schemas import (
    DepartmentCreate,
    DepartmentUpdate,
    LoginRequest,
    RoleCreate,
    RoleUpdate,
    UserCreate,
    UserUpdate,
)
from .security import (
    create_access_token,
    get_current_user,
    get_user_roles_and_permissions,
    require_permission,
)
from .services import (
    all_departments,
    create_department,
    create_role,
    create_user,
    dashboard,
    delete_department,
    delete_role,
    delete_user,
    department_tree,
    get_user,
    permission_list,
    role_list,
    update_department,
    update_role,
    update_user,
    user_list,
)


FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
app = FastAPI(title="企业组织架构与 RBAC 权限管理系统", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.on_event("startup")
def startup() -> None:
    init_db()


def handle_service_error(error: Exception) -> None:
    if isinstance(error, LookupError):
        raise HTTPException(status_code=404, detail=str(error)) from error
    if isinstance(error, ValueError):
        raise HTTPException(status_code=400, detail=str(error)) from error
    raise error


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "rbac"}


@app.post("/api/auth/login")
def login(payload: LoginRequest) -> dict:
    with db_session() as connection:
        user = connection.execute(
            "SELECT id, username, password_hash, is_active FROM users WHERE username = ?",
            (payload.username,),
        ).fetchone()
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="用户名或密码错误")
    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="账号已停用")
    return {
        "access_token": create_access_token(user["id"], user["username"]),
        "token_type": "bearer",
    }


@app.get("/api/auth/me")
def me(current_user: dict = Depends(get_current_user)) -> dict:
    roles, permissions = get_user_roles_and_permissions(current_user["id"])
    return {**current_user, "roles": roles, "permissions": permissions}


@app.get("/api/dashboard")
def get_dashboard(
    _: dict = Depends(require_permission("dashboard:read")),
) -> dict:
    return dashboard()


@app.get("/api/departments")
def list_departments(
    _: dict = Depends(require_permission("department:read")),
) -> dict:
    return {"tree": department_tree(), "items": all_departments()}


@app.post("/api/departments", status_code=status.HTTP_201_CREATED)
def add_department(
    payload: DepartmentCreate,
    _: dict = Depends(require_permission("department:write")),
) -> dict:
    try:
        return create_department(payload.model_dump())
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.put("/api/departments/{department_id}")
def edit_department(
    department_id: int,
    payload: DepartmentUpdate,
    _: dict = Depends(require_permission("department:write")),
) -> dict:
    try:
        return update_department(department_id, payload.model_dump())
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.delete("/api/departments/{department_id}")
def remove_department(
    department_id: int,
    _: dict = Depends(require_permission("department:write")),
) -> dict:
    try:
        delete_department(department_id)
        return {"message": "部门已删除"}
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.get("/api/users")
def list_users(
    _: dict = Depends(require_permission("user:read")),
) -> list[dict]:
    return user_list()


@app.post("/api/users", status_code=status.HTTP_201_CREATED)
def add_user(
    payload: UserCreate,
    _: dict = Depends(require_permission("user:write")),
) -> dict:
    try:
        return create_user(payload.model_dump())
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.put("/api/users/{user_id}")
def edit_user(
    user_id: int,
    payload: UserUpdate,
    _: dict = Depends(require_permission("user:write")),
) -> dict:
    try:
        return update_user(user_id, payload.model_dump())
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.delete("/api/users/{user_id}")
def remove_user(
    user_id: int,
    _: dict = Depends(require_permission("user:write")),
) -> dict:
    try:
        delete_user(user_id)
        return {"message": "用户已删除"}
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.get("/api/roles")
def list_roles(
    _: dict = Depends(require_permission("role:read")),
) -> list[dict]:
    return role_list()


@app.post("/api/roles", status_code=status.HTTP_201_CREATED)
def add_role(
    payload: RoleCreate,
    _: dict = Depends(require_permission("role:write")),
) -> dict:
    try:
        return create_role(payload.model_dump())
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.put("/api/roles/{role_id}")
def edit_role(
    role_id: int,
    payload: RoleUpdate,
    _: dict = Depends(require_permission("role:write")),
) -> dict:
    try:
        return update_role(role_id, payload.model_dump())
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.delete("/api/roles/{role_id}")
def remove_role(
    role_id: int,
    _: dict = Depends(require_permission("role:write")),
) -> dict:
    try:
        delete_role(role_id)
        return {"message": "角色已删除"}
    except (ValueError, LookupError) as error:
        handle_service_error(error)


@app.get("/api/permissions")
def list_permissions(
    _: dict = Depends(require_permission("permission:read")),
) -> list[dict]:
    return permission_list()
