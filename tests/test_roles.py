"""Only admins may change the catalog, and the last admin cannot be removed."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select

from forseti.auth.service import create_user, find_user, role_of
from forseti.cli import run_cli
from forseti.db import make_session_factory
from forseti.models import User
from tests.conftest import build_test_settings, seed_admin_and_login
from tests.support import json_of, make_client

_PASSWORD = "viewer-password-123"
_ADMIN_ROUTES = ("/api/v1/admin/guardrail-versions", "/api/v1/admin/guardrail-versions/fetch")


def _login_viewer(client: TestClient, engine: Engine) -> str:
    """Create a viewer, sign in, and return the CSRF token.

    Args:
        client: Active TestClient.
        engine: Clean test engine.

    Returns:
        CSRF token.
    """
    with make_session_factory(engine)() as db:
        create_user(db, username="reader", display_name="Reader", password=_PASSWORD)
    resp = client.post("/api/v1/auth/login", json={"username": "reader", "password": _PASSWORD})
    assert json_of(resp)["user"]["role"] == "viewer"
    return str(resp.cookies["forseti_csrf"])


@pytest.mark.parametrize("path", _ADMIN_ROUTES)
def test_viewer_cannot_change_the_catalog(clean_db: Engine, web_root: Path, path: str) -> None:
    """A viewer is refused, and a wrong CSRF token is still named first."""
    client = make_client(clean_db, web_root)
    csrf = _login_viewer(client, clean_db)
    assert client.get("/api/v1/guardrails").status_code == 200
    body = {"tag": "1.0.0"}
    refused = client.post(path, json=body, headers={"x-csrf-token": csrf})
    assert (refused.status_code, str(json_of(refused)["code"])) == (403, "forbidden")
    assert json_of(client.post(path, json=body))["code"] == "csrf_invalid"


def test_admin_role_is_visible_and_allowed(clean_db: Engine, web_root: Path) -> None:
    """An admin passes the role check and sees the role in the profile."""
    client = make_client(clean_db, web_root)
    csrf = seed_admin_and_login(client, clean_db)
    assert json_of(client.get("/api/v1/auth/me"))["role"] == "admin"
    answer = client.post(_ADMIN_ROUTES[1], json={"tag": "1.0.0"}, headers={"x-csrf-token": csrf})
    assert json_of(answer)["code"] == "token_not_configured"


def _stored_roles(engine: Engine) -> dict[str, str]:
    with make_session_factory(engine)() as db:
        return {user.username: user.role for user in db.scalars(select(User))}


def test_role_commands(
    clean_db: Engine, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI creates both roles, changes them, and keeps one active admin."""
    settings = build_test_settings(tmp_path)

    def _run(*args: str) -> int:
        return run_cli(args, settings=settings)

    account = ("--display-name", "D", "--password", _PASSWORD)
    for command, name in (("create-admin", "root"), ("create-user", "reader")):
        assert _run(command, "--username", name, *account) == 0
    assert _run("set-role", "--username", "root", "--role", "viewer") == 2
    assert "last active admin" in capsys.readouterr().err
    steps = (
        ("reader", "admin", 0),
        ("root", "viewer", 0),
        ("nobody", "admin", 2),
        ("root", "owner", 2),
        ("root", "", 2),
    )
    for name, role, code in steps:
        assert _run("set-role", "--username", name, "--role", role) == code
    assert _stored_roles(clean_db) == {"root": "viewer", "reader": "admin"}


def test_names_that_differ_only_in_case(clean_db: Engine) -> None:
    """A case variant finds its account and cannot become a second one."""
    with make_session_factory(clean_db)() as db:
        create_user(db, username="Alice", display_name="A", password=_PASSWORD)
        found = find_user(db, "alice")
        assert found is not None and found.username == "Alice"
        with pytest.raises(ValueError, match="taken"):
            create_user(db, username="ALICE", display_name="A", password=_PASSWORD)
        # Accounts from before 0.4.0 can still differ only in case.
        db.add(
            User(username="ALICE", display_name="A", password_hash="x", created_at=found.created_at)
        )
        db.commit()
        assert find_user(db, "alice") is None
        exact = find_user(db, "ALICE")
        assert exact is not None and exact.username == "ALICE"


def test_unknown_role_is_refused() -> None:
    """A role outside the known ones never reaches a response."""
    with pytest.raises(ValueError, match="role"):
        role_of("owner")
