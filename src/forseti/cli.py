"""Command-line interface for Forseti administration and migrations."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path

import uvicorn
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError

from forseti.auth.service import Role, create_user, role_of, set_user_role, utc_now
from forseti.db import create_db_engine, make_session_factory, run_migrations
from forseti.guardrails.fetcher import fetch_and_import_release
from forseti.guardrails.importer import import_index_bytes
from forseti.models import OidcJti
from forseti.oidc.verifier import replay_cutoff
from forseti.settings import Settings


def _cmd_migrate(settings: Settings) -> int:
    """Run advisory-locked Alembic upgrade to head.

    Args:
        settings: Runtime settings.

    Returns:
        Zero on success.
    """
    run_migrations(settings.database_url, "head")
    print("migrations upgraded to head")
    return 0


def _cmd_serve(settings: Settings) -> int:
    """Upgrade migrations to head and launch the Uvicorn HTTP server.

    Args:
        settings: Runtime settings.

    Returns:
        Zero when the server exits cleanly.
    """
    run_migrations(settings.database_url, "head")
    host = os.environ.get("FORSETI_BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("FORSETI_BIND_PORT", "8000"))
    uvicorn.run(
        "forseti.app:create_runtime_app",
        factory=True,
        host=host,
        port=port,
        proxy_headers=False,  # client_ip decides which forwarded headers count
    )
    return 0


def _parse_flags(args: Sequence[str], defaults: Mapping[str, str]) -> dict[str, str]:
    """Parse `--name value` pairs.

    Args:
        args: CLI arguments after the subcommand.
        defaults: Known flags with their default values.

    Returns:
        Value of every known flag.

    Raises:
        ValueError: When a flag is unknown, incomplete, or has no value.
    """
    values = dict(defaults)
    idx = 0
    while idx < len(args):
        flag = args[idx]
        if flag not in values or idx + 1 >= len(args):
            raise ValueError(f"Unknown or incomplete flag: {flag}")
        values[flag] = args[idx + 1]
        idx += 2
    missing = [flag for flag, value in values.items() if not value]
    if missing:
        raise ValueError(f"missing value for {', '.join(missing)}")
    return values


def _cmd_create_user(settings: Settings, args: Sequence[str], *, role: Role) -> int:
    """Create a local user account.

    Args:
        settings: Runtime settings.
        args: CLI flags for user creation.
        role: Role of the new account.

    Returns:
        Zero on success.
    """
    flags = _parse_flags(
        args,
        {
            "--username": "",
            "--display-name": "",
            "--password": os.environ.get("FORSETI_ADMIN_PASSWORD", ""),
        },
    )
    engine = create_db_engine(settings.database_url)
    try:
        with make_session_factory(engine)() as db:
            user = create_user(
                db,
                username=flags["--username"],
                display_name=flags["--display-name"],
                password=flags["--password"],
                role=role,
            )
        print(f"created {user.role} {user.username} ({user.id})")
        return 0
    finally:
        engine.dispose()


def _cmd_set_role(settings: Settings, args: Sequence[str]) -> int:
    """Change the role of an existing account.

    Args:
        settings: Runtime settings.
        args: CLI flags `--username` and `--role`.

    Returns:
        Zero on success.
    """
    flags = _parse_flags(args, {"--username": "", "--role": ""})
    role = role_of(flags["--role"])
    engine = create_db_engine(settings.database_url)
    try:
        with make_session_factory(engine)() as db:
            user = set_user_role(db, username=flags["--username"], role=role)
        print(f"{user.username} is now {user.role}")
        return 0
    finally:
        engine.dispose()


def _cmd_import_index(settings: Settings, args: Sequence[str]) -> int:
    """Import a guardrails index JSON file from disk.

    Args:
        settings: Runtime settings.
        args: Positional file path argument.

    Returns:
        Zero on success.

    Raises:
        ValueError: When file path argument count is not 1.
    """
    if len(args) != 1:
        raise ValueError("import-index requires exactly one <file> path")
    raw = Path(args[0]).read_bytes()
    engine = create_db_engine(settings.database_url)
    try:
        with make_session_factory(engine)() as db:
            result = import_index_bytes(db, raw)
        print(
            f"imported version={result.tag} created={result.created} "
            f"guardrails={result.guardrail_count} resolved={result.resolved_reports}"
        )
        return 0
    finally:
        engine.dispose()


def _cmd_fetch_guardrails(settings: Settings, args: Sequence[str]) -> int:
    """Fetch, verify, and import a guardrails release tag from GitHub Releases.

    Args:
        settings: Runtime settings.
        args: Positional semantic version tag argument.

    Returns:
        Zero on success.

    Raises:
        ValueError: When tag argument count is not 1.
    """
    if len(args) != 1:
        raise ValueError("fetch-guardrails requires exactly one <tag> argument")
    engine = create_db_engine(settings.database_url)
    try:
        result = fetch_and_import_release(
            make_session_factory(engine), tag=args[0], settings=settings
        )
        print(
            f"fetched version={result.tag} created={result.created} "
            f"guardrails={result.guardrail_count} resolved={result.resolved_reports}"
        )
        return 0
    finally:
        engine.dispose()


def _cmd_purge_jti(settings: Settings) -> int:
    """Delete oidc_jti rows whose tokens can no longer verify.

    Args:
        settings: Runtime settings.

    Returns:
        Zero on success.
    """
    engine = create_db_engine(settings.database_url)
    try:
        with make_session_factory(engine)() as db:
            cutoff = replay_cutoff(utc_now())
            result = db.execute(delete(OidcJti).where(OidcJti.exp < cutoff))
            db.commit()
            purged = int(getattr(result, "rowcount", 0) or 0)
        print(f"purged {purged} expired jti rows")
        return 0
    finally:
        engine.dispose()


def _dispatch(cmd: str, rest: Sequence[str], cfg: Settings) -> int:
    """Route a CLI subcommand to its implementation.

    Args:
        cmd: Subcommand name.
        rest: Remaining arguments.
        cfg: Runtime settings.

    Returns:
        Exit code from the subcommand.

    Raises:
        ValueError: When subcommand is unrecognized.
    """
    no_arg_handlers = {
        "serve": _cmd_serve,
        "migrate": _cmd_migrate,
        "purge-jti": _cmd_purge_jti,
    }
    if cmd in no_arg_handlers:
        return no_arg_handlers[cmd](cfg)
    arg_handlers: dict[str, Callable[[Settings, Sequence[str]], int]] = {
        "create-admin": partial(_cmd_create_user, role="admin"),
        "create-user": partial(_cmd_create_user, role="viewer"),
        "set-role": _cmd_set_role,
        "import-index": _cmd_import_index,
        "fetch-guardrails": _cmd_fetch_guardrails,
    }
    if cmd in arg_handlers:
        return arg_handlers[cmd](cfg, rest)
    raise ValueError(f"Unknown command: {cmd}")


def run_cli(argv: Sequence[str], settings: Settings | None = None) -> int:
    """Dispatch a Forseti CLI command and return exit code.

    Args:
        argv: Command-line arguments excluding program name.
        settings: Optional Settings override for testing.

    Returns:
        Process exit status code (0 on success, 2 on usage error).
    """
    cfg = settings if settings is not None else Settings()
    if not argv:
        print(
            "usage: forseti {serve|migrate|create-admin|create-user|set-role|"
            "import-index|fetch-guardrails|purge-jti}",
            file=sys.stderr,
        )
        return 2
    try:
        return _dispatch(argv[0], argv[1:], cfg)
    except (SQLAlchemyError, OSError, RuntimeError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main() -> None:
    """Console script entrypoint for `forseti`.

    Raises:
        SystemExit: Always exits with the status code from `run_cli`.
    """
    raise SystemExit(run_cli(sys.argv[1:]))
