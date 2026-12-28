"""Client address resolution behind reverse proxies."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network

from fastapi import Request

from forseti.settings import Settings

type _Address = IPv4Address | IPv6Address
type _Networks = tuple[IPv4Network | IPv6Network, ...]

_IPV6_CLIENT_PREFIX = 64


def _parse(raw: str) -> _Address | None:
    """Parse an address, unwrapping IPv4-mapped IPv6.

    Args:
        raw: Candidate address text.

    Returns:
        Parsed address or None.
    """
    try:
        parsed = ip_address(raw.strip())
    except ValueError:
        return None
    return getattr(parsed, "ipv4_mapped", None) or parsed


def _is_trusted(address: _Address, networks: _Networks) -> bool:
    """Report whether an address belongs to a configured proxy.

    Args:
        address: Parsed address.
        networks: Trusted proxy networks.

    Returns:
        True when any network contains the address.
    """
    return any(address in network for network in networks)


def _forwarded_client(hops: list[str], networks: _Networks) -> str | None:
    """Walk forwarded hops from the trusted end to the first unknown address.

    Args:
        hops: `X-Forwarded-For` entries, client first.
        networks: Trusted proxy networks.

    Returns:
        Client address, or None when no hop is a usable address.
    """
    client: str | None = None
    for hop in reversed(hops):
        address = _parse(hop)
        if address is None:
            break
        client = str(address)
        if not _is_trusted(address, networks):
            break
    return client


def _split_hops(request: Request) -> list[str]:
    """Collect forwarded hops across repeated headers.

    Args:
        request: Incoming request.

    Returns:
        Non-empty entries in header order.
    """
    joined = ",".join(request.headers.getlist("x-forwarded-for"))
    return [hop.strip() for hop in joined.split(",") if hop.strip()]


def _cloudflare_client(request: Request) -> str | None:
    """Read the address Cloudflare reports when no hop list was forwarded.

    Args:
        request: Incoming request.

    Returns:
        Client address or None.
    """
    address = _parse(request.headers.get("cf-connecting-ip", ""))
    return str(address) if address is not None else None


def client_network(ip: str) -> str:
    """Return the part of an address that one client cannot change.

    An IPv6 client usually owns a whole /64 network, so its addresses count as one.

    Args:
        ip: Client address text.

    Returns:
        The /64 network of an IPv6 address, otherwise the text itself.
    """
    try:
        address = ip_address(ip)
    except ValueError:
        return ip
    if isinstance(address, IPv6Address):
        return str(ip_network((address, _IPV6_CLIENT_PREFIX), strict=False))
    return ip


def client_ip(request: Request, settings: Settings) -> str:
    """Resolve the client address without believing values a client can set.

    Forwarding headers count only when the TCP peer is in `trusted_proxies`.
    `X-Forwarded-For` comes before `CF-Connecting-IP`: a proxy that does not know
    the Cloudflare header passes it on unchanged, so a client could set it.

    Args:
        request: Incoming request.
        settings: Runtime settings.

    Returns:
        Client IP address string, or `unknown`.
    """
    peer = request.client.host if request.client is not None else ""
    networks = settings.trusted_proxy_networks()
    address = _parse(peer)
    forwarded: str | None = None
    if address is not None and _is_trusted(address, networks):
        forwarded = _forwarded_client(_split_hops(request), networks)
        forwarded = forwarded or _cloudflare_client(request)
    return forwarded or peer or "unknown"
