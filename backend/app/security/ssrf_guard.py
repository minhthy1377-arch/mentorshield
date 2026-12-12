"""SSRF Guard for outbound URL / RDAP / GitHub inspection."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
}

_ALLOWED_SCHEMES = {"http", "https"}


class SSRFBlockedError(Exception):
    """Raised when a URL targets a private, loopback, link-local, or invalid destination."""


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    # Check carrier-grade NAT (100.64.0.0/10) explicitly alongside standard reserved checks.
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    if isinstance(ip, ipaddress.IPv4Address) and ip in cgnat:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_url(url: str, *, resolve_dns: bool = False) -> str:
    """Validate URL scheme and verify target is not internal/loopback/metadata.

    Args:
        url: User-supplied URL to inspect.
        resolve_dns: If True, resolves DNS and verifies every returned IP is public.
    """
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Empty or non-string URL.")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Disallowed URL scheme: {parsed.scheme!r}")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL missing hostname.")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith((".localhost", ".local", ".internal")):
        raise SSRFBlockedError(f"Blocked internal hostname: {hostname!r}")

    # Direct IP literal check
    try:
        if _is_forbidden_ip(hostname):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {hostname}")
        return url.strip()
    except ValueError:
        pass

    if resolve_dns:
        try:
            addr_infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SSRFBlockedError(f"Unable to resolve hostname {hostname!r}: {exc}") from exc

        for info in addr_infos:
            resolved_ip = info[4][0].split("%")[0]
            if _is_forbidden_ip(resolved_ip):
                raise SSRFBlockedError(
                    f"Hostname {hostname!r} resolved to forbidden IP {resolved_ip}."
                )

    return url.strip()
