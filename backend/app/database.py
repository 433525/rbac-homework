import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

import bcrypt


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATABASE_PATH = Path(
    os.getenv("RBAC_DB_PATH", str(PROJECT_ROOT / "data" / "rbac.db"))
)


def get_connection() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    """Commit or roll back the transaction, then release the SQLite handle."""
    with closing(get_connection()) as connection, connection:
        yield connection


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    with db_session() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS departments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                parent_id INTEGER REFERENCES departments(id) ON DELETE RESTRICT,
                leader TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                department_id INTEGER REFERENCES departments(id) ON DELETE RESTRICT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS roles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                resource TEXT NOT NULL,
                action TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_roles (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
                PRIMARY KEY (user_id, role_id)
            );

            CREATE TABLE IF NOT EXISTS role_permissions (
                role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
                permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
                PRIMARY KEY (role_id, permission_id)
            );
            """
        )
        seed_data(connection)


def seed_data(connection: sqlite3.Connection) -> None:
    existing = connection.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
    if existing:
        return

    now = utc_now()
    connection.executemany(
        "INSERT INTO departments (name, parent_id, leader, created_at) VALUES (?, ?, ?, ?)",
        [
            ("西安鸥鹏科技", None, "行政中心", now),
            ("技术研发部", 1, "张工", now),
            ("产品运营部", 1, "李经理", now),
            ("人才发展部", 1, "王老师", now),
        ],
    )
    connection.executemany(
        "INSERT INTO roles (name, description) VALUES (?, ?)",
        [
            ("超级管理员", "可以管理系统内全部资源"),
            ("部门管理员", "可以查看组织和用户"),
            ("普通员工", "可以查看个人工作台"),
        ],
    )
    connection.executemany(
        "INSERT INTO permissions (code, name, resource, action) VALUES (?, ?, ?, ?)",
        [
            ("dashboard:read", "查看工作台", "dashboard", "read"),
            ("department:read", "查看组织架构", "department", "read"),
            ("department:write", "维护组织架构", "department", "write"),
            ("user:read", "查看用户", "user", "read"),
            ("user:write", "维护用户", "user", "write"),
            ("role:read", "查看角色", "role", "read"),
            ("role:write", "维护角色", "role", "write"),
            ("permission:read", "查看权限", "permission", "read"),
            ("permission:write", "维护权限", "permission", "write"),
        ],
    )
    passwords = {
        "admin": "Admin@123",
        "manager": "Manager@123",
        "employee": "Employee@123",
    }
    connection.executemany(
        """
        INSERT INTO users
        (username, full_name, email, password_hash, department_id, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
        """,
        [
            (
                "admin",
                "系统管理员",
                "admin@example.com",
                hash_password(passwords["admin"]),
                1,
                now,
            ),
            (
                "manager",
                "研发负责人",
                "manager@example.com",
                hash_password(passwords["manager"]),
                2,
                now,
            ),
            (
                "employee",
                "项目成员",
                "employee@example.com",
                hash_password(passwords["employee"]),
                2,
                now,
            ),
        ],
    )
    connection.executemany(
        "INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)",
        [(1, 1), (2, 2), (3, 3)],
    )
    connection.executemany(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
        [
            (1, permission_id)
            for permission_id in range(1, 10)
        ]
        + [(2, 1), (2, 2), (2, 4), (3, 1)],
    )


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def reset_db(path: str | Path) -> None:
    global DATABASE_PATH
    DATABASE_PATH = Path(path)
    if DATABASE_PATH.exists():
        DATABASE_PATH.unlink()
    init_db()

