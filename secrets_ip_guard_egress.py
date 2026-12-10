"""Outbound URL and IP denylist checks for the secrets & IP guard (pure stdlib, offline, fail-closed).

Split out of secrets_ip_guard.py, which re-exports every public name here.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Callable, Iterable, Sequence

BLOCKED_HOSTNAMES = frozenset({
    'localhost',
    'localhost.localdomain',
    'metadata.google.internal',
    'instance-data',
    'ip6-localhost',
    'ip6-loopback',
})
BLOCKED_HOST_SUFFIXES = ('.local', '.internal', '.localhost')
SECRET_QUERY_KEYS = frozenset({
    'token', 'access_token', 'auth', 'authorization',
    'api_key', 'apikey', 'key', 'secret',
    'password', 'passwd', 'pwd', 'signature', 'sig',
})

_SCHEME_RE = re.compile(r'\A([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)([^#]*)(?:#(.*))?\Z')
_HOST_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
_PORT_RE = re.compile(r'\A[0-9]{1,5}\Z', re.ASCII)


class DenylistConfigError(ValueError):
    """Raised fail-closed when IP or content denylist configuration is malformed."""



def parse_ip_denylist(raw: str | Iterable[str] | None) -> tuple[list[ipaddress.IPv4Network | ipaddress.IPv6Network], list[str], list[str]]:
    """Parse IP/CIDR/hostname/wildcard-suffix denylist rules fail-closed."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    exact_hosts: list[str] = []
    wildcard_suffixes: list[str] = []
    if raw is None:
        return nets, exact_hosts, wildcard_suffixes
    if isinstance(raw, str):
        tokens = [part.strip() for part in re.split(r'[\r\n,;]+', raw) if part.strip()]
    else:
        tokens = [str(part).strip() for part in raw if str(part).strip()]
    for tok in tokens:
        lower = tok.lower().rstrip('.')
        if not lower or '\x00' in lower:
            raise DenylistConfigError(f'Empty/invalid IP denylist token: {tok!r}')
        if '/' in lower:
            try:
                nets.append(ipaddress.ip_network(lower, strict=False))
                continue
            except ValueError as exc:
                raise DenylistConfigError(f'Invalid CIDR in IP denylist: {tok!r}') from exc
        if lower.startswith('*.'):
            suffix = lower[1:]
            if len(suffix) < 3 or not _HOST_RE.fullmatch(suffix.lstrip('.')):
                raise DenylistConfigError(f'Invalid wildcard domain in IP denylist: {tok!r}')
            wildcard_suffixes.append(suffix)
            continue
        try:
            addr = ipaddress.ip_address(lower.strip('[]'))
            nets.append(ipaddress.ip_network(addr))
            continue
        except ValueError:
            pass
        if not _HOST_RE.fullmatch(lower):
            raise DenylistConfigError(f'Invalid host/IP rule in denylist: {tok!r}')
        exact_hosts.append(lower)
    return nets, exact_hosts, wildcard_suffixes


def _normalize_ip_variants(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    variants: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            variants.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            variants.append(addr.sixtofour)
        if addr.teredo is not None:
            variants.extend(addr.teredo)
    return variants


def check_ip_address(raw_ip: str, *, extra_nets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] = ()) -> tuple[bool, str, str]:
    """Return (allowed, code, reason) for a single IP literal."""
    cleaned = raw_ip.strip().strip('[]')
    if '%' in cleaned:
        cleaned = cleaned.split('%', 1)[0]
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, 'INVALID_IP', f'Unparseable IP literal rejected: {cleaned!r}'
    for addr in _normalize_ip_variants(parsed):
        if addr.is_loopback:
            return False, 'BLOCKED_LOOPBACK_IP', f'Loopback IP blocked: {parsed}'
        if addr.is_private:
            return False, 'BLOCKED_PRIVATE_IP', f'Private/ULA IP blocked: {parsed}'
        if addr.is_link_local:
            return False, 'BLOCKED_LINK_LOCAL_IP', f'Link-local/metadata IP blocked: {parsed}'
        if addr.is_multicast:
            return False, 'BLOCKED_MULTICAST_IP', f'Multicast IP blocked: {parsed}'
        if addr.is_unspecified:
            return False, 'BLOCKED_UNSPECIFIED_IP', f'Unspecified IP blocked: {parsed}'
        if addr.is_reserved:
            return False, 'BLOCKED_RESERVED_IP', f'Reserved IP blocked: {parsed}'
        if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network('100.64.0.0/10'):
            return False, 'BLOCKED_CGNAT_IP', f'CGNAT IP blocked: {parsed}'
        for net in extra_nets:
            if addr.version == net.version and addr in net:
                return False, 'DENYLIST_CIDR_MATCH', f'IP {parsed} matched denylist rule {net}'
    return True, 'OK', 'Public routable IP allowed'


def _parse_ipv4_numeric_shorthand(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal, hex, or octal IPv4 shorthand forms such as 2130706433 or 0x7f.0.0.1."""
    parts = host.split('.')
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(('0x', '0X')):
                nums.append(int(part, 16))
            elif len(part) > 1 and part.startswith('0') and all('0' <= c <= '7' for c in part):
                nums.append(int(part, 8))
            elif part.isdigit():
                nums.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    if len(nums) == 1 and 0 <= nums[0] <= 0xFFFFFFFF:
        return ipaddress.IPv4Address(nums[0])
    if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
        return ipaddress.IPv4Address(sum(n << (8 * (3 - i)) for i, n in enumerate(nums)))
    return None


_PERCENT_HEX_RE = re.compile(r'%([0-9a-fA-F]{2})')


def _unquote_plus_offline(raw: str) -> str:
    """Percent-decode a query token offline without importing urllib."""
    text = raw.replace('+', ' ')
    out = bytearray()
    pos = 0
    for match in _PERCENT_HEX_RE.finditer(text):
        if match.start() > pos:
            out.extend(text[pos:match.start()].encode('utf-8', errors='replace'))
        out.append(int(match.group(1), 16))
        pos = match.end()
    if pos < len(text):
        out.extend(text[pos:].encode('utf-8', errors='replace'))
    return out.decode('utf-8', errors='replace')


def _normalize_query_key(raw_key: str, *, max_rounds: int = 16) -> str | None:
    """Percent-decode a query key to a fixed point; return None fail-closed if ambiguous."""
    key = raw_key
    for _ in range(max_rounds):
        decoded = _unquote_plus_offline(key)
        if decoded == key:
            return key.strip().lower()
        key = decoded
    if _unquote_plus_offline(key) == key:
        return key.strip().lower()
    return None


def validate_outbound_url(
    raw_url: object,
    *,
    allow_http: bool = False,
    extra_denylist: str | Iterable[str] | None = None,
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> dict[str, object]:
    """Validate an outbound URL against HTTPS, credential, SSRF, IP/CIDR, and DNS-rebinding rules."""
    if not isinstance(raw_url, str) or not raw_url.strip() or any(ord(c) < 32 or ord(c) == 127 for c in raw_url):
        return {'allowed': False, 'code': 'INVALID_URL', 'reason': 'URL must be a clean non-empty string'}
    extra_nets, exact_hosts, wildcard_suffixes = parse_ip_denylist(extra_denylist)
    m = _SCHEME_RE.fullmatch(raw_url.strip())
    if not m:
        return {'allowed': False, 'code': 'INVALID_URL', 'reason': 'Malformed URL structure'}
    scheme, authority, path_and_query, _fragment = m.groups()
    scheme_lower = scheme.lower()
    if scheme_lower not in (('https', 'http') if allow_http else ('https',)):
        return {'allowed': False, 'code': 'DISALLOWED_SCHEME', 'reason': f'Disallowed URL scheme: {scheme_lower}'}
    if not authority:
        return {'allowed': False, 'code': 'MISSING_HOST', 'reason': 'URL host cannot be empty'}
    if '@' in authority:
        return {'allowed': False, 'code': 'EMBEDDED_CREDENTIALS', 'reason': 'URL must not contain embedded userinfo credentials'}
    host_raw, refusal = _split_authority_host(authority)
    if refusal is not None:
        return refusal
    host = host_raw.strip().lower().rstrip('.')
    if not host:
        return {'allowed': False, 'code': 'MISSING_HOST', 'reason': 'URL host cannot be empty'}
    refusal = _check_query_keys(path_and_query) or _check_host_denylist(host, exact_hosts, wildcard_suffixes)
    if refusal is not None:
        return refusal
    try:
        ipaddress.ip_address(host.split('%', 1)[0])
        allowed_ip, code, reason = check_ip_address(host, extra_nets=extra_nets)
        return {'allowed': allowed_ip, 'code': code, 'reason': reason, 'host': host}
    except ValueError:
        pass
    numeric_v4 = _parse_ipv4_numeric_shorthand(host)
    if numeric_v4 is not None:
        allowed_ip, code, reason = check_ip_address(str(numeric_v4), extra_nets=extra_nets)
        return {'allowed': allowed_ip, 'code': code, 'reason': reason, 'host': str(numeric_v4)}
    if not _HOST_RE.fullmatch(host):
        return {'allowed': False, 'code': 'INVALID_HOST', 'reason': f'Invalid hostname syntax: {host!r}'}
    if '.' not in host:
        return {'allowed': False, 'code': 'SINGLE_LABEL_HOST', 'reason': f'Unqualified internal host blocked: {host}'}
    return _check_resolved_host(host, resolver, extra_nets)


def _split_authority_host(authority: str) -> tuple[str, dict[str, object] | None]:
    """(raw host, refusal or None) from a URL authority, validating IPv6 brackets and the port."""
    if authority.startswith('['):
        if ']' not in authority:
            return '', {'allowed': False, 'code': 'INVALID_HOST', 'reason': 'Unclosed IPv6 host bracket'}
        bracket_end = authority.index(']')
        rest = authority[bracket_end + 1:]
        if rest and (not rest.startswith(':') or not _valid_port(rest[1:])):
            return '', {'allowed': False, 'code': 'INVALID_PORT', 'reason': 'Invalid TCP port'}
        return authority[1:bracket_end], None
    if authority.count(':') > 1:
        return '', {'allowed': False, 'code': 'INVALID_HOST', 'reason': 'Bare IPv6 literal must be bracketed'}
    if ':' in authority:
        host_raw, port_raw = authority.split(':', 1)
        if not _valid_port(port_raw):
            return '', {'allowed': False, 'code': 'INVALID_PORT', 'reason': 'Invalid TCP port'}
        return host_raw, None
    return authority, None


def _valid_port(port_raw: str) -> bool:
    return bool(_PORT_RE.fullmatch(port_raw)) and 1 <= int(port_raw) <= 65535


def _check_query_keys(path_and_query: str) -> dict[str, object] | None:
    """Refuse a query string carrying a secret-named or over-encoded parameter key."""
    if '?' not in path_and_query:
        return None
    for pair in path_and_query.split('?', 1)[1].split('&'):
        if not pair:
            continue
        norm_key = _normalize_query_key(pair.split('=', 1)[0])
        if norm_key is None:
            return {'allowed': False, 'code': 'AMBIGUOUS_QUERY_PARAM', 'reason': 'Over-encoded query parameter key rejected fail-closed'}
        if norm_key in SECRET_QUERY_KEYS:
            return {'allowed': False, 'code': 'SECRET_QUERY_PARAM', 'reason': 'Sensitive query parameter rejected'}
    return None


def _check_host_denylist(host: str, exact_hosts: Iterable[str], wildcard_suffixes: Iterable[str]) -> dict[str, object] | None:
    """Refuse built-in internal hostnames and the caller's exact/wildcard host rules."""
    if host in BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in BLOCKED_HOST_SUFFIXES):
        return {'allowed': False, 'code': 'BLOCKED_INTERNAL_HOST', 'reason': f'Internal hostname blocked: {host}'}
    if host in exact_hosts:
        return {'allowed': False, 'code': 'DENYLIST_HOST_MATCH', 'reason': f'Hostname matched denylist rule: {host}'}
    for suf in wildcard_suffixes:
        if host == suf.lstrip('.') or host.endswith(suf):
            return {'allowed': False, 'code': 'DENYLIST_WILDCARD_MATCH', 'reason': f'Hostname matched denylist suffix *{suf}'}
    return None


def _check_resolved_host(host: str, resolver: Callable[[str], Sequence[str]] | None, extra_nets) -> dict[str, object]:
    """Fail closed without a resolver; otherwise every resolved address must pass the IP checks (anti-rebinding)."""
    if resolver is None:
        return {
            'allowed': False,
            'code': 'DNS_RESOLVER_REQUIRED',
            'reason': f'Offline SSRF guard refuses unverified hostname {host} without a DNS resolver or --resolved-ip',
            'host': host,
        }
    try:
        resolved_ips = list(resolver(host))
    except Exception as exc:
        return {'allowed': False, 'code': 'DNS_RESOLUTION_FAILED', 'reason': f'DNS lookup failed for {host}: {type(exc).__name__}'}
    if not resolved_ips:
        return {'allowed': False, 'code': 'DNS_EMPTY', 'reason': f'DNS returned zero addresses for {host}'}
    for ip_item in resolved_ips:
        allowed_ip, code, reason = check_ip_address(str(ip_item), extra_nets=extra_nets)
        if not allowed_ip:
            return {'allowed': False, 'code': code, 'reason': f'DNS rebinding/denylist check failed for {host}: {reason}', 'host': host}
    return {'allowed': True, 'code': 'OK', 'reason': 'Outbound URL passed SSRF & denylist checks', 'host': host}
