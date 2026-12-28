"""Startup security assertions that refuse unsafe runtime configurations."""

from __future__ import annotations

import logging
from collections.abc import Mapping

from forseti.logging import log_event
from forseti.settings import DEFAULT_OIDC_JWKS_URL, Settings

_LOGGER = logging.getLogger("forseti.startup")
_MIN_SECRET_BYTES = 32
_PLACEHOLDER_PREFIX = "replace-with"


class StartupRefusal(RuntimeError):
    """Raised when runtime settings violate a mandatory security invariant."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def warn_removed_settings(environ: Mapping[str, str]) -> None:
    """Log a warning when a setting that no longer exists is still switched on.

    Args:
        environ: Process environment.
    """
    if environ.get("FORSETI_TRUSTED_PROXY", "").strip().lower() in {"1", "true", "yes", "on"}:
        log_event(
            _LOGGER,
            "setting_removed",
            name="FORSETI_TRUSTED_PROXY",
            use="FORSETI_TRUSTED_PROXIES",
        )


def _proxies_invalid(settings: Settings) -> bool:
    """Report whether the trusted proxy list fails to parse.

    Args:
        settings: Loaded runtime configuration.

    Returns:
        True when an entry is not an IP address or network.
    """
    try:
        settings.trusted_proxy_networks()
    except ValueError:
        return True
    return False


def check_runtime(settings: Settings) -> None:
    """Validate security-critical startup settings and fail closed.

    Args:
        settings: Loaded runtime configuration.

    Raises:
        StartupRefusal: When any mandatory security invariant is violated.
    """
    is_test = settings.env == "test"
    checks: tuple[tuple[bool, str], ...] = (
        (len(settings.session_secret.encode("utf-8")) < _MIN_SECRET_BYTES, "weak_session_secret"),
        (settings.session_secret.startswith(_PLACEHOLDER_PREFIX), "placeholder_secret"),
        (_proxies_invalid(settings), "invalid_trusted_proxies"),
        (not settings.oidc_audience.strip(), "missing_oidc_audience"),
        (is_test and bool(settings.trusted_proxies.strip()), "test_env_with_trusted_proxy"),
        (
            settings.oidc_jwks_url != DEFAULT_OIDC_JWKS_URL and not is_test,
            "unsafe_oidc_jwks_override",
        ),
        (
            not settings.guardrails_api_base.startswith("https://") and not is_test,
            "insecure_guardrails_api_base",
        ),
        (not settings.cookie_secure and not is_test, "insecure_cookie_in_production"),
    )
    for violated, reason in checks:
        if violated:
            raise StartupRefusal(reason)
