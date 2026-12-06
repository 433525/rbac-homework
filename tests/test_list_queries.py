"""Batch list reads without changing their public shape or ordering."""

import sqlite3

import pytest

from backend.app import database, services


@pytest.fixture
def populated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "lists.db")
    database.init_db()
    with database.db_session() as connection:
        connection.executemany(
            "INSERT INTO roles (id, name) VALUES (?, ?)",
            [(i, f"role-{i}") for i in range(4, 15)],
        )
        connection.executemany(
            """INSERT INTO users (id, username, full_name, password_hash, created_at)
               VALUES (?, ?, 'Member', 'unused', '2026-01-01')""",
            [(i, f"user-{i}") for i in range(4, 15)],
        )
        connection.executemany(
            "INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)",
            [(4, 4), (4, 2), (5, 4)],
        )
        connection.executemany(
            "INSERT INTO role_permissions (role_id, permission_id) VALUES (4, ?)",
            [(3,), (1,)],
        )


@pytest.fixture
def observed_reads(populated_db, monkeypatch):
    connections, selects = [], []
    original_connect = sqlite3.connect

    def connect(*args, **kwargs):
        connection = original_connect(*args, **kwargs)
        connections.append(1)

        def trace(statement):
            if statement.lstrip().upper().startswith(("SELECT", "WITH")):
                selects.append(statement)

        connection.set_trace_callback(trace)
        return connection

    monkeypatch.setattr(sqlite3, "connect", connect)
    return connections, selects


def test_user_list_reads_roles_in_batches(observed_reads):
    users = services.user_list()
    assert [user["id"] for user in users] == list(range(1, 15))
    assert set(users[3]) == {
        "id", "username", "full_name", "email", "department_id",
        "department_name", "is_active", "created_at", "roles",
    }
    assert users[3]["department_name"] is None
    assert [role["id"] for role in users[3]["roles"]] == [2, 4]
    assert users[3]["roles"][1] == {"id": 4, "name": "role-4", "description": ""}
    assert users[-1]["roles"] == []
    connections, selects = observed_reads
    assert len(connections) == 1
    assert 0 < len(selects) <= 2


def test_role_list_reads_counts_and_permissions_in_batches(observed_reads):
    roles = services.role_list()
    assert [role["id"] for role in roles] == list(range(1, 15))
    role = roles[3]
    assert set(role) == {"id", "name", "description", "user_count", "permissions"}
    assert role["user_count"] == 2
    assert [permission["id"] for permission in role["permissions"]] == [1, 3]
    assert set(role["permissions"][0]) == {"id", "code", "name", "resource", "action"}
    assert roles[-1]["user_count"] == 0
    assert roles[-1]["permissions"] == []
    connections, selects = observed_reads
    assert len(connections) == 1
    assert 0 < len(selects) <= 2


def test_dashboard_releases_connection(populated_db, monkeypatch):
    opened = []
    original_connect = sqlite3.connect

    def connect(*args, **kwargs):
        opened.append(original_connect(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(sqlite3, "connect", connect)
    assert services.dashboard()["users"] == 14
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].execute("SELECT 1")


def test_failed_write_rolls_back_and_closes_the_connection(populated_db):
    with pytest.raises(sqlite3.IntegrityError):
        with database.db_session() as connection:
            connection.execute("INSERT INTO roles (name) VALUES ('transient role')")
            connection.execute("INSERT INTO roles (name) VALUES ('transient role')")
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")
    with database.db_session() as check:
        assert check.execute("SELECT id FROM roles WHERE name = 'transient role'").fetchone() is None
