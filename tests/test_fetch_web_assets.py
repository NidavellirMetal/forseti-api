"""The image build downloads the web release without leaking its token."""

from __future__ import annotations

import hashlib
import io
import json
import runpy
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from tests.conftest import FIXTURE_INDEX_PATH

_SCRIPT = Path(__file__).parents[1] / "scripts" / "fetch_web_assets.py"
_TOKEN = "build-secret-value"
_ASSET = "web.tar.gz"


@cache
def _archive(name: str = "index.html") -> bytes:
    """Pack one file. The result is cached, because gzip stores the time.

    Args:
        name: Name inside the archive.

    Returns:
        Archive bytes.
    """
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        bundle.add(FIXTURE_INDEX_PATH, arcname=name)
    return buffer.getvalue()


class _Host:
    """One HTTP host that records path and Authorization of each request."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str | None]] = []
        self.routes: dict[str, list[tuple[int, str, bytes]]] = {}
        host = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                host.seen.append((self.path, self.headers.get("Authorization")))
                answers = host.routes.get(self.path, [(404, "", b"")])
                status, location, body = answers.pop(0) if len(answers) > 1 else answers[0]
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()


@pytest.fixture(name="hosts")
def _two_hosts() -> Iterator[tuple[_Host, _Host]]:
    """Serve GitHub and its storage host.

    Yields:
        Both hosts.
    """
    pair = (_Host(), _Host())
    yield pair
    for host in pair:
        host.server.shutdown()
        host.server.server_close()


@dataclass(frozen=True)
class _Done:
    """Result of one script run."""

    code: object
    output: str


class _Build:
    """Runs the script as the image build does."""

    def __init__(
        self, tmp_path: Path, patch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.out = tmp_path / "out"
        self._root = tmp_path
        self._patch = patch
        self._capsys = capsys

    def run(self, host: _Host, *, token: str = "", archive: bytes | None = None) -> _Done:
        """Download from a GitHub double.

        Args:
            host: GitHub double.
            token: Token to mount, if any.
            archive: Bytes whose digest the lock file pins.

        Returns:
            Exit code and output.
        """
        digest = hashlib.sha256(_archive() if archive is None else archive).hexdigest()
        lock = {"repo": "owner/web", "tag": "v1.0.0", "asset": _ASSET, "sha256": digest}
        (self._root / "web.lock").write_text(json.dumps(lock), encoding="utf-8")
        if token:
            (self._root / "token").write_text(f"{token}\n", encoding="utf-8")
        flags = ["--lock", str(self._root / "web.lock"), "--dest", str(self.out)]
        flags += ["--token-file", str(self._root / "token"), "--retry-wait", "0"]
        flags += ["--api-base", host.base, "--web-base", host.base]
        self._patch.setattr("sys.argv", [str(_SCRIPT), *flags])
        with pytest.raises(SystemExit) as stopped:
            runpy.run_path(str(_SCRIPT), run_name="__main__")
        captured = self._capsys.readouterr()
        return _Done(stopped.value.code, f"{captured.out}{captured.err}{stopped.value.code}")


@pytest.fixture(name="build")
def _script_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> _Build:
    """Prepare a script run in a temporary folder.

    Args:
        tmp_path: Temporary folder.
        monkeypatch: Patches the command line.
        capsys: Captures the output.

    Returns:
        Script runner.
    """
    return _Build(tmp_path, monkeypatch, capsys)


def _serve_private_release(host: _Host, target: str) -> None:
    assets = [{"id": 1, "name": "other"}, {"id": 7, "name": _ASSET}]
    release = json.dumps({"assets": assets}).encode()
    host.routes["/repos/owner/web/releases/tags/v1.0.0"] = [(200, "", release)]
    host.routes["/repos/owner/web/releases/assets/7"] = [(302, target, b"")]


def test_public_download_needs_no_token(build: _Build, hosts: tuple[_Host, _Host]) -> None:
    """A server error is tried again, and the archive is unpacked."""
    github, _ = hosts
    path = f"/owner/web/releases/download/v1.0.0/{_ASSET}"
    github.routes[path] = [(502, "", b""), (200, "", _archive())]
    done = build.run(github)
    assert done.code == 0, done.output
    assert (build.out / "index.html").read_bytes() == FIXTURE_INDEX_PATH.read_bytes()
    assert github.seen == [(path, None)] * 2


def test_token_stays_on_the_api_host(build: _Build, hosts: tuple[_Host, _Host]) -> None:
    """The storage host gets no token, and no output contains it."""
    github, storage = hosts
    storage.routes["/signed?sig=1"] = [(200, "", _archive())]
    _serve_private_release(github, f"{storage.base}/signed?sig=1")
    done = build.run(github, token=_TOKEN)
    assert done.code == 0, done.output
    assert {auth for _, auth in github.seen} == {f"Bearer {_TOKEN}"}
    assert storage.seen == [("/signed?sig=1", None)]
    assert _TOKEN not in done.output


@pytest.mark.parametrize("token", ["", _TOKEN])
def test_missing_release_is_explained(
    build: _Build, hosts: tuple[_Host, _Host], token: str
) -> None:
    """Without a token the error says that a private repository needs one."""
    done = build.run(hosts[0], token=token)
    assert done.code != 0 and len(hosts[0].seen) == 1
    assert ("needs a token" in done.output) == (not token)
    assert _TOKEN not in done.output


def test_changed_archive_is_refused(build: _Build, hosts: tuple[_Host, _Host]) -> None:
    """Nothing is unpacked when the digest differs from the lock file."""
    github, storage = hosts
    storage.routes["/signed"] = [(200, "", _archive("changed.html"))]
    _serve_private_release(github, f"{storage.base}/signed")
    done = build.run(github, token=_TOKEN)
    assert done.code != 0 and "sha256 mismatch" in done.output
    assert not build.out.exists()


@pytest.mark.parametrize("target", ["ftp://127.0.0.1/x", "file:///etc/passwd"])
def test_redirect_keeps_the_scheme(build: _Build, hosts: tuple[_Host, _Host], target: str) -> None:
    """A redirect cannot leave HTTP."""
    _serve_private_release(hosts[0], target)
    done = build.run(hosts[0], token=_TOKEN)
    assert done.code != 0 and "redirect from http" in done.output


def test_archive_cannot_leave_the_folder(build: _Build, hosts: tuple[_Host, _Host]) -> None:
    """A path with `..` is refused even when the digest matches."""
    escape = _archive("../escape.html")
    hosts[0].routes[f"/owner/web/releases/download/v1.0.0/{_ASSET}"] = [(200, "", escape)]
    with pytest.raises(tarfile.OutsideDestinationError):
        build.run(hosts[0], archive=escape)
    assert not (build.out.parent / "escape.html").exists()
