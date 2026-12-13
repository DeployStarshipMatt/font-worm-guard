"""Characterization tests for the outbound URL / IP denylist helpers in secrets_ip_guard_egress.

Every case is offline: resolvers are in-process lambdas and all hosts are synthetic or
documentation/public-resolver literals. Assertions avoid stdlib ``is_private`` table details
that differ between Python 3.11 and later releases; where the exact refusal code depends on
those tables, only the fail-closed outcome is pinned.
"""

from __future__ import annotations

import ipaddress
import pathlib
import sys
import unittest

SECURITY = pathlib.Path(__file__).resolve().parents[1]
if str(SECURITY) not in sys.path:
    sys.path.insert(0, str(SECURITY))

import secrets_ip_guard
import secrets_ip_guard_egress as egress

PUBLIC_V4 = '8.8.8.8'
PUBLIC_V6 = '2606:4700:4700::1111'


class PublicSurfaceTests(unittest.TestCase):
    def test_facade_re_exports_the_same_objects(self) -> None:
        for name in (
            'BLOCKED_HOST_SUFFIXES', 'BLOCKED_HOSTNAMES', 'SECRET_QUERY_KEYS',
            'DenylistConfigError', 'check_ip_address', 'parse_ip_denylist', 'validate_outbound_url',
        ):
            self.assertIs(getattr(secrets_ip_guard, name), getattr(egress, name), name)

    def test_constants_are_immutable_and_lowercase(self) -> None:
        self.assertIsInstance(egress.BLOCKED_HOSTNAMES, frozenset)
        self.assertIsInstance(egress.SECRET_QUERY_KEYS, frozenset)
        self.assertIsInstance(egress.BLOCKED_HOST_SUFFIXES, tuple)
        for value in (*egress.BLOCKED_HOSTNAMES, *egress.SECRET_QUERY_KEYS, *egress.BLOCKED_HOST_SUFFIXES):
            self.assertEqual(value, value.lower())
        for suffix in egress.BLOCKED_HOST_SUFFIXES:
            self.assertTrue(suffix.startswith('.'), suffix)

    def test_denylist_config_error_is_a_value_error(self) -> None:
        self.assertTrue(issubclass(egress.DenylistConfigError, ValueError))


class ParseIpDenylistTests(unittest.TestCase):
    def test_none_and_blank_inputs_yield_empty_rules(self) -> None:
        for raw in (None, '', '   ', ',,;\n\r', [], ['', '  ']):
            self.assertEqual(egress.parse_ip_denylist(raw), ([], [], []), repr(raw))

    def test_string_separators_and_rule_kinds(self) -> None:
        nets, hosts, suffixes = egress.parse_ip_denylist('10.0.0.1/8, 8.8.8.8;[::1]\nExample.COM.\r\n*.Foo.Example')
        self.assertEqual(nets, [
            ipaddress.ip_network('10.0.0.0/8'),  # host bits are masked (strict=False)
            ipaddress.ip_network('8.8.8.8/32'),
            ipaddress.ip_network('::1/128'),
        ])
        self.assertEqual(hosts, ['example.com'])  # lowercased, trailing dot stripped
        self.assertEqual(suffixes, ['.foo.example'])

    def test_iterable_input_is_stripped_and_stringified(self) -> None:
        nets, hosts, suffixes = egress.parse_ip_denylist([' 8.8.8.8 ', ' *.Foo.com ', 'hooks.example.com'])
        self.assertEqual(nets, [ipaddress.ip_network('8.8.8.8/32')])
        self.assertEqual(hosts, ['hooks.example.com'])
        self.assertEqual(suffixes, ['.foo.com'])

    def test_wildcard_minimum_length_boundary(self) -> None:
        self.assertEqual(egress.parse_ip_denylist('*.ab')[2], ['.ab'])
        with self.assertRaises(egress.DenylistConfigError):
            egress.parse_ip_denylist('*.a')

    def test_malformed_tokens_raise_fail_closed(self) -> None:
        for raw in (
            '.',                 # empty after trailing-dot strip
            'a\x00b',            # embedded NUL
            '10.0.0.0/99',       # impossible prefix length
            '10.0.0/8x',         # garbage CIDR
            '*.ex_ample.com',    # invalid wildcard label
            'bad_host',          # invalid hostname
            '-leading.example',  # hostname may not start with '-'
            'exämple.com',  # non-ASCII hostname
            ['8.8.8.8', 'not valid'],
        ):
            with self.assertRaises(egress.DenylistConfigError, msg=repr(raw)):
                egress.parse_ip_denylist(raw)

    def test_invalid_cidr_error_chains_the_underlying_value_error(self) -> None:
        with self.assertRaises(egress.DenylistConfigError) as ctx:
            egress.parse_ip_denylist('10.0.0.0/99')
        self.assertIsInstance(ctx.exception.__cause__, ValueError)
        self.assertIn('10.0.0.0/99', str(ctx.exception))


class CheckIpAddressTests(unittest.TestCase):
    def assertBlocked(self, raw: str, code: str | None = None, **kwargs) -> None:
        allowed, got_code, reason = egress.check_ip_address(raw, **kwargs)
        self.assertFalse(allowed, f'{raw} unexpectedly allowed')
        self.assertNotEqual(got_code, 'OK')
        self.assertTrue(reason)
        if code is not None:
            self.assertEqual(got_code, code, raw)

    def test_public_addresses_are_allowed(self) -> None:
        for raw in (PUBLIC_V4, PUBLIC_V6, f' {PUBLIC_V4} ', f'[{PUBLIC_V6}]', '100.128.0.1', '100.63.255.255'):
            self.assertEqual(egress.check_ip_address(raw), (True, 'OK', 'Public routable IP allowed'), raw)

    def test_unparseable_literals_are_rejected(self) -> None:
        for raw in ('', '   ', 'garbage', '256.0.0.1', '1.2.3', '::g', '[]'):
            self.assertBlocked(raw, 'INVALID_IP')

    def test_stable_refusal_codes(self) -> None:
        self.assertBlocked('127.0.0.1', 'BLOCKED_LOOPBACK_IP')
        self.assertBlocked('127.255.255.254', 'BLOCKED_LOOPBACK_IP')
        self.assertBlocked('::1', 'BLOCKED_LOOPBACK_IP')
        self.assertBlocked('[::1]', 'BLOCKED_LOOPBACK_IP')
        self.assertBlocked('10.0.0.1', 'BLOCKED_PRIVATE_IP')
        self.assertBlocked('192.168.1.1', 'BLOCKED_PRIVATE_IP')
        self.assertBlocked('fd00::1', 'BLOCKED_PRIVATE_IP')
        self.assertBlocked('224.0.0.1', 'BLOCKED_MULTICAST_IP')
        self.assertBlocked('ff02::1', 'BLOCKED_MULTICAST_IP')

    def test_cgnat_range_boundaries(self) -> None:
        self.assertBlocked('100.64.0.0', 'BLOCKED_CGNAT_IP')
        self.assertBlocked('100.127.255.255', 'BLOCKED_CGNAT_IP')
        self.assertTrue(egress.check_ip_address('100.63.255.255')[0])
        self.assertTrue(egress.check_ip_address('100.128.0.0')[0])

    def test_metadata_unspecified_and_reserved_ranges_fail_closed(self) -> None:
        # Exact code depends on the interpreter's ipaddress tables; the refusal does not.
        for raw in ('169.254.169.254', 'fe80::1', '0.0.0.0', '::', '240.0.0.1', '255.255.255.255'):
            self.assertBlocked(raw)

    def test_zone_id_is_stripped_before_classification(self) -> None:
        allowed, _code, reason = egress.check_ip_address('fe80::1%eth0')
        self.assertFalse(allowed)
        self.assertNotIn('%', reason)
        self.assertBlocked('::1%lo0', 'BLOCKED_LOOPBACK_IP')

    def test_embedded_ipv4_in_ipv6_is_checked(self) -> None:
        for raw in ('::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:169.254.169.254', '2002:7f00:1::', '2002:a00:1::'):
            self.assertBlocked(raw)

    def test_extra_nets_match_only_same_ip_version(self) -> None:
        self.assertBlocked(PUBLIC_V4, 'DENYLIST_CIDR_MATCH', extra_nets=[ipaddress.ip_network('8.8.8.0/24')])
        self.assertBlocked(PUBLIC_V4, 'DENYLIST_CIDR_MATCH', extra_nets=[ipaddress.ip_network('0.0.0.0/0')])
        self.assertTrue(egress.check_ip_address(PUBLIC_V4, extra_nets=[ipaddress.ip_network('::/0')])[0])
        self.assertTrue(egress.check_ip_address(PUBLIC_V6, extra_nets=[ipaddress.ip_network('0.0.0.0/0')])[0])
        self.assertTrue(egress.check_ip_address(PUBLIC_V4, extra_nets=())[0])

    def test_built_in_ranges_win_over_extra_nets(self) -> None:
        self.assertBlocked('127.0.0.1', 'BLOCKED_LOOPBACK_IP', extra_nets=[ipaddress.ip_network('127.0.0.0/8')])


if __name__ == '__main__':
    unittest.main()
