"""Shared builders for report, deviation, and client test setup."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx2
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from forseti.app import create_app
from forseti.jsonutil import loads_object
from forseti.oidc.verifier import OidcClaims
from tests.conftest import MutableJwksHandler, OidcKeyPair, build_test_settings, mint_jwt


class JsonView:
    """Typed view of a decoded JSON document, for assertions on nested values."""

    def __init__(self, value: object) -> None:
        self.value = value

    def __getitem__(self, key: str | int) -> JsonView:
        """Return the member of an object or the item of a list.

        Args:
            key: Member name or list index.

        Returns:
            View of the nested value.

        Raises:
            TypeError: When the document has another shape at this place.
        """
        if isinstance(self.value, dict) and isinstance(key, str):
            return JsonView(self.value[key])
        if isinstance(self.value, list) and isinstance(key, int):
            return JsonView(self.value[key])
        raise TypeError(f"cannot read {key!r} from {type(self.value).__name__}")

    def __iter__(self) -> Iterator[JsonView]:
        """Walk the items of a list.

        Yields:
            View of each item.

        Raises:
            TypeError: When the document is not a list.
        """
        if not isinstance(self.value, list):
            raise TypeError("not a JSON list")
        for item in self.value:
            yield JsonView(item)

    def __len__(self) -> int:
        """Return the number of items or members.

        Returns:
            Length of the list or object.

        Raises:
            TypeError: When the document is a scalar.
        """
        if not isinstance(self.value, (list, dict)):
            raise TypeError("a JSON scalar has no length")
        return len(self.value)

    def __contains__(self, item: object) -> bool:
        """Report whether a list has an item, an object a member, or a text a part.

        Args:
            item: Searched value.

        Returns:
            True when it is present.
        """
        if isinstance(self.value, str):
            return isinstance(item, str) and item in self.value
        return isinstance(self.value, (list, dict)) and item in self.value

    def __eq__(self, other: object) -> bool:
        """Compare the document with a plain value or another view.

        Args:
            other: Expected value.

        Returns:
            True when both are equal.
        """
        return self.value == (other.value if isinstance(other, JsonView) else other)

    def __hash__(self) -> int:
        """Hash a scalar, so that views fit in sets.

        Returns:
            Hash of the wrapped value.
        """
        return hash(self.value)

    def __int__(self) -> int:
        """Return a wrapped integer.

        Returns:
            The number.

        Raises:
            TypeError: When the value is not an integer.
        """
        if not isinstance(self.value, int):
            raise TypeError(f"{type(self.value).__name__} is not an integer")
        return self.value

    def __str__(self) -> str:
        """Return the wrapped value as text.

        Returns:
            Text of the value.
        """
        return str(self.value)

    def __repr__(self) -> str:
        """Show the wrapped value in assertion messages.

        Returns:
            Representation of the value.
        """
        return repr(self.value)


def json_of(response: httpx2.Response) -> JsonView:
    """Decode a response body without losing type checks.

    Args:
        response: HTTP response.

    Returns:
        View of the JSON body.
    """
    return JsonView(loads_object(response.content))


def make_claims(**overrides: str) -> OidcClaims:
    """Build verified claims with a fresh jti.

    Args:
        **overrides: String claim fields to replace.

    Returns:
        OidcClaims for a synthetic tag build.
    """
    fields: dict[str, str] = {
        "jti": f"jti-{uuid4()}",
        "repository": "pirlruc/sample",
        "repository_id": "700",
        "tag": "v1.0.0",
        "sha": "a" * 40,
    }
    fields.update(overrides)
    return OidcClaims(
        jti=fields["jti"],
        exp=datetime.now(UTC) + timedelta(minutes=5),
        repository=fields["repository"],
        repository_id=fields["repository_id"],
        repository_owner="pirlruc",
        ref=f"refs/tags/{fields['tag']}",
        tag=fields["tag"],
        sha=fields["sha"],
        run_id="1",
        run_attempt="1",
        job_workflow_ref="pirlruc/sample/.github/workflows/r.yml@refs/tags/v1",
    )


def make_deviation(gid: str, review: date, **extra: object) -> dict[str, object]:
    """Build one schema-valid deviation entry.

    Args:
        gid: Guardrail ID.
        review: Review deadline.
        **extra: Additional or replacement fields.

    Returns:
        Deviation payload object.
    """
    entry: dict[str, object] = {
        "id": gid,
        "why": "Synthetic reason.",
        "owner": "pirlruc",
        "epic": "SYN-001",
        "review": review.isoformat(),
    }
    entry.update(extra)
    return entry


def make_payload(deviations: list[dict[str, object]]) -> dict[str, object]:
    """Wrap deviations in a v1 report payload for the synthetic catalog commit.

    Args:
        deviations: Deviation entries.

    Returns:
        Report payload object.
    """
    return {
        "schema_version": 1,
        "generator": "forseti-report-action@1.0.0",
        "guardrails": {"commit": "1" * 40, "path": "docs/guardrails"},
        "deviations": deviations,
        "deviations_file_sha256": "b" * 64,
    }


def edited_index(raw: bytes, **top_level: object) -> dict[str, object]:
    """Decode the synthetic index and replace top-level fields.

    Args:
        raw: Synthetic index bytes.
        **top_level: Replacement top-level values.

    Returns:
        Decoded index object.

    Raises:
        TypeError: When the fixture is not a JSON object.
    """
    parsed = loads_object(raw)
    if not isinstance(parsed, dict):
        raise TypeError("index fixture must be an object")
    return {**{str(k): v for k, v in parsed.items()}, **top_level}


def make_client(engine: Engine, web_root: Path, **overrides: object) -> TestClient:
    """Create a TestClient that returns 500 responses instead of raising.

    Args:
        engine: Clean test engine.
        web_root: Temporary SPA directory.
        **overrides: Settings overrides.

    Returns:
        Configured TestClient.
    """
    jwks = MutableJwksHandler([])
    app = create_app(
        build_test_settings(web_root, **overrides),
        engine=engine,
        jwks_transport=httpx2.MockTransport(jwks.handle),
    )
    return TestClient(app, raise_server_exceptions=False)


def post_report(
    client: TestClient,
    keypair: OidcKeyPair,
    payload: dict[str, object],
    **claims: object,
) -> httpx2.Response:
    """Post a report signed with the test keypair.

    Args:
        client: Active TestClient.
        keypair: Signing keypair.
        payload: Report payload.
        **claims: OIDC claim overrides.

    Returns:
        HTTP response.
    """
    resp: httpx2.Response = client.post(
        "/api/v1/reports",
        content=json.dumps(payload),
        headers={"Authorization": f"Bearer {mint_jwt(keypair, overrides=claims)}"},
    )
    return resp
