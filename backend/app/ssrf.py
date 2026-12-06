"""SSRF validation primitives. No DNS lookup or outbound connection is performed here."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit


def is_public_ip(ip: str) -> bool:
    address = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return bool(address.is_global) and not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


def validate_resolved_addresses(addresses: Iterable[str]) -> tuple[str, ...]:
    """Validate all DNS answers and return the exact IP set a caller must pin to."""
    validated = []
    for candidate in addresses:
        try:
            address = ipaddress.ip_address(candidate.split("%", 1)[0])
        except ValueError as exc:
            raise ValueError(f"Resolver returned an invalid IP address: {candidate}") from exc
        if not is_public_ip(str(address)):
            raise ValueError(f"Blocked non-public destination address: {address}")
        if str(address) not in validated:
            validated.append(str(address))
    if not validated:
        raise ValueError("No resolved destination addresses were supplied")
    return tuple(validated)


def validated_connection_target(url: str, resolved_addresses: Iterable[str]) -> dict:
    """Return a destination only when every resolved address is public.

    Any future HTTP client must connect to one of the returned, validated IPs
    while retaining the original hostname for Host and TLS SNI. Re-resolving
    at connection time would invalidate this guarantee.
    """
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http(s) URLs with a host are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Embedded URL credentials are not allowed for outbound requests")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port") from exc
    addresses = validate_resolved_addresses(resolved_addresses)
    try:
        literal = ipaddress.ip_address(parsed.hostname.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None and str(literal) not in addresses:
        raise ValueError("Resolved destination does not match the URL IP literal")
    return {
        "url": url,
        "hostname": parsed.hostname,
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "addresses": addresses,
        "pin_required": True,
    }


def assert_safe_url(url: str, resolved_addresses: Iterable[str] | None = None) -> str:
    """Validate a URL without resolving its hostname or connecting to it."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http(s) URLs with a host are allowed")
    try:
        literal = ipaddress.ip_address(parsed.hostname.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        validate_resolved_addresses([str(literal)])
    elif resolved_addresses is None:
        raise ValueError("Hostname must be resolved and its IP addresses pinned before any connection")
    else:
        validate_resolved_addresses(resolved_addresses)
    return url
