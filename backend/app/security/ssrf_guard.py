"""SSRF Guard for outbound URL / QR Code / OAuth / RDAP inspection.

Enforces:
- Only http:// and https:// schemes allowed
- No embedded URL credentials or control characters
- Blocks localhost, cloud metadata endpoints, internal domain suffixes
- Blocks IPv4/IPv6 private (RFC1918), loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16),
  CGNAT (100.64.0.0/10), unspecified (0.0.0.0/::), IPv4-mapped IPv6 (::ffff:127.0.0.1),
  and obfuscated integer/hex/octal IPv4 encodings (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
- DNS resolution check blocking any hostname that resolves to a non-public IP
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from urllib.parse import urlparse

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".home.arpa")
_ALLOWED_SCHEMES = {"http", "https"}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class SSRFBlockedError(ValueError):
    """Raised when a URL targets a private, loopback, link-local, metadata, or invalid destination."""


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:169.254.169.254
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _try_parse_obfuscated_ipv4(hostname: str) -> str | None:
    """Detect decimal/hex/octal/shorthand IPv4 encodings (e.g., 2130706433, 0x7f000001, 0177.0.0.1, 127.1)."""
    parts = hostname.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    parsed_parts: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        parsed_parts.append(val)

    try:
        if len(parsed_parts) == 1:
            packed = struct.pack("!I", parsed_parts[0])
        elif len(parsed_parts) == 2:
            if parsed_parts[0] > 0xFF or parsed_parts[1] > 0xFFFFFF:
                return None
            packed = struct.pack("!I", (parsed_parts[0] << 24) | parsed_parts[1])
        elif len(parsed_parts) == 3:
            if parsed_parts[0] > 0xFF or parsed_parts[1] > 0xFF or parsed_parts[2] > 0xFFFF:
                return None
            packed = struct.pack("!I", (parsed_parts[0] << 24) | (parsed_parts[1] << 16) | parsed_parts[2])
        else:
            if any(p > 0xFF for p in parsed_parts):
                return None
            packed = bytes(parsed_parts)
        return str(ipaddress.IPv4Address(packed))
    except (struct.error, ValueError):
        return None


def validate_public_url(
    url: str,
    *,
    resolve_dns: bool = False,
    allow_unresolved: bool = False,
) -> str:
    """Validate URL scheme and verify target is not internal/loopback/metadata.

    Args:
        url: User-supplied URL to inspect.
        resolve_dns: If True, resolves DNS and verifies every returned IP is public.
        allow_unresolved: If True (used for static lexical analysis that makes NO outbound fetch),
            DNS NXDOMAIN/offline gaierror is tolerated while any resolved private IP is STILL blocked.
    """
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Empty or non-string URL.")

    cleaned = url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\t", "\x00")):
        raise SSRFBlockedError("Control characters are not permitted in URL.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Disallowed URL scheme: {parsed.scheme!r}")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL missing hostname.")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal hostname: {hostname!r}")

    # Direct IPv4/IPv6 literal check (strip IPv6 zone identifier if any)
    bare_host = hostname.split("%")[0]
    parsed_ip: str | None = None
    try:
        parsed_ip = str(ipaddress.ip_address(bare_host))
    except ValueError:
        parsed_ip = _try_parse_obfuscated_ipv4(bare_host)

    if parsed_ip is not None:
        if _is_forbidden_ip(parsed_ip):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {hostname} ({parsed_ip})")
        return cleaned

    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            if allow_unresolved:
                return cleaned
            raise SSRFBlockedError(f"Unable to resolve hostname {hostname!r}: {exc}") from exc

        for info in addr_infos:
            resolved_ip = info[4][0].split("%")[0]
            if _is_forbidden_ip(resolved_ip):
                raise SSRFBlockedError(
                    f"Hostname {hostname!r} resolved to forbidden IP {resolved_ip}."
                )

    return cleaned


# Alias for compatibility with pivotguard naming
validate_safe_url = validate_public_url
