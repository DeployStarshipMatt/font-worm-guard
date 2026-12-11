"""Characterization tests for the outbound URL / IP denylist helpers in secrets_ip_guard_egress.

Every case is offline: resolvers are in-process lambdas and all hosts are synthetic or
documentation/public-resolver literals. Assertions avoid stdlib ``is_private`` table details
that differ between Python 3.11 and later releases; where the exact refusal code depends on
those tables, only the fail-closed outcome is pinned.
"""

from __future__ import annotations

import ipaddress
import unittest

import secrets_ip_guard
import secrets_ip_guard_egress as egress

PUBLIC_V4 = '8.8.8.8'
PUBLIC_V6 = '2606:4700:4700::1111'


def _public(_host: str) -> list[str]:
    return [PUBLIC_V4]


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


class ValidateOutboundUrlInputContractTests(unittest.TestCase):
    def assertCode(self, url: object, code: str, **kwargs) -> dict[str, object]:
        res = egress.validate_outbound_url(url, **kwargs)
        self.assertIsInstance(res, dict)
        self.assertIs(res['allowed'], code == 'OK', f'{url!r} -> {res}')
        self.assertEqual(res['code'], code, f'{url!r} -> {res}')
        self.assertIsInstance(res['reason'], str)
        self.assertTrue(res['reason'])
        return res

    def test_non_string_empty_and_control_character_inputs(self) -> None:
        for url in (None, 123, 1.5, True, b'https://8.8.8.8/', ['https://8.8.8.8/'], '', '   ',
                    'https://8.8.8.8/\n', 'https://8.8.8.8/\x00', 'https://8.8.8.8\x7f/', '\thttps://8.8.8.8/'):
            res = self.assertCode(url, 'INVALID_URL')
            self.assertNotIn('host', res)

    def test_malformed_structure(self) -> None:
        for url in ('not a url', '8.8.8.8', '//8.8.8.8/', 'https:8.8.8.8', '1https://8.8.8.8/', 'https//8.8.8.8'):
            self.assertCode(url, 'INVALID_URL')

    def test_scheme_policy(self) -> None:
        for url in ('ftp://8.8.8.8/', 'file://8.8.8.8/etc', 'gopher://8.8.8.8/', 'http://8.8.8.8/'):
            self.assertCode(url, 'DISALLOWED_SCHEME')
        self.assertCode('HTTPS://8.8.8.8/', 'OK')
        self.assertCode('http://8.8.8.8/', 'OK', allow_http=True)
        self.assertCode('HtTp://8.8.8.8/', 'OK', allow_http=True)
        self.assertCode('ftp://8.8.8.8/', 'DISALLOWED_SCHEME', allow_http=True)

    def test_surrounding_whitespace_is_trimmed(self) -> None:
        self.assertEqual(self.assertCode(f' https://{PUBLIC_V4}/ ', 'OK')['host'], PUBLIC_V4)

    def test_missing_host(self) -> None:
        for url in ('https:///path', 'https://:443/', 'https://./', 'https://?q=1'):
            self.assertCode(url, 'MISSING_HOST')

    def test_embedded_credentials(self) -> None:
        for url in ('https://' + 'user:pw' + '@8.8.8.8/', 'https://user@8.8.8.8/', 'https://@8.8.8.8/'):
            self.assertCode(url, 'EMBEDDED_CREDENTIALS')

    def test_ipv6_bracket_and_bare_literal_rules(self) -> None:
        self.assertCode('https://[::1', 'INVALID_HOST')
        self.assertCode('https://a:b:c/', 'INVALID_HOST')
        self.assertCode(f'https://{PUBLIC_V6}/', 'INVALID_HOST')
        self.assertCode('https://[::1]x/', 'INVALID_PORT')
        self.assertEqual(self.assertCode(f'https://[{PUBLIC_V6}]:443/', 'OK')['host'], PUBLIC_V6)

    def test_port_boundaries(self) -> None:
        for port in ('0', '65536', '99999', '', '-1', '+80', '080000', 'http', '８０', '٨٠'):
            self.assertCode(f'https://{PUBLIC_V4}:{port}/', 'INVALID_PORT')
            self.assertCode(f'https://[{PUBLIC_V6}]:{port}/', 'INVALID_PORT')
        for port in ('1', '443', '00443', '65535'):
            self.assertCode(f'https://{PUBLIC_V4}:{port}/', 'OK')


class ValidateOutboundUrlQueryTests(unittest.TestCase):
    def code(self, url: str, **kwargs) -> str:
        return str(egress.validate_outbound_url(url, **kwargs)['code'])

    def test_every_secret_key_is_refused_case_insensitively(self) -> None:
        for key in sorted(egress.SECRET_QUERY_KEYS):
            for variant in (key, key.upper()):
                self.assertEqual(self.code(f'https://{PUBLIC_V4}/?{variant}=x'), 'SECRET_QUERY_PARAM', variant)
                self.assertEqual(self.code(f'https://{PUBLIC_V4}/?a=1&{variant}'), 'SECRET_QUERY_PARAM', variant)

    def test_encoded_and_plus_spaced_keys_are_normalised(self) -> None:
        for query in ('%74oken=1', 'api%5Fkey=1', '+token+=1', '%2574oken=1', 'TOK%45N=1'):
            self.assertEqual(self.code(f'https://{PUBLIC_V4}/?{query}'), 'SECRET_QUERY_PARAM', query)

    def test_over_encoding_depth_boundary(self) -> None:
        # '%' + '25'*n + '61pi_key' needs n+1 decode rounds; 16 rounds are allowed before failing closed.
        self.assertEqual(self.code(f'https://{PUBLIC_V4}/?%' + '25' * 15 + '61pi_key=1'), 'SECRET_QUERY_PARAM')
        self.assertEqual(self.code(f'https://{PUBLIC_V4}/?%' + '25' * 16 + '61pi_key=1'), 'AMBIGUOUS_QUERY_PARAM')
        self.assertEqual(self.code(f'https://{PUBLIC_V4}/?%' + '25' * 40 + '61pi_key=1'), 'AMBIGUOUS_QUERY_PARAM')

    def test_benign_queries_and_fragments_pass(self) -> None:
        for suffix in ('?', '?&&', '?tokenized=1', '?page=2&sort=asc', '?=token', '?q=token', '#token=1', '/path/token'):
            self.assertEqual(self.code(f'https://{PUBLIC_V4}/{suffix}'), 'OK', suffix)

    def test_query_check_runs_before_host_checks(self) -> None:
        self.assertEqual(self.code('https://localhost/?token=1'), 'SECRET_QUERY_PARAM')
        self.assertEqual(self.code('https://127.0.0.1/?secret=1'), 'SECRET_QUERY_PARAM')


class ValidateOutboundUrlHostTests(unittest.TestCase):
    def res(self, url: str, **kwargs) -> dict[str, object]:
        return egress.validate_outbound_url(url, **kwargs)

    def test_built_in_internal_hostnames_and_suffixes(self) -> None:
        hosts = [*egress.BLOCKED_HOSTNAMES, 'LOCALHOST.', 'Metadata.Google.Internal.']
        hosts += [f'svc{suffix}' for suffix in egress.BLOCKED_HOST_SUFFIXES]
        for host in hosts:
            res = self.res(f'https://{host}/', resolver=_public)
            self.assertEqual(res['code'], 'BLOCKED_INTERNAL_HOST', host)
            self.assertFalse(res['allowed'])

    def test_invalid_hostname_syntax(self) -> None:
        # Only whole-host edges and the character set are validated (not each dotted label).
        for host in ('exa_mple.com', '-bad.example', 'bad.example-', '.lead.example', 'exämple.com', 'a b.example'):
            self.assertEqual(self.res(f'https://{host}/', resolver=_public)['code'], 'INVALID_HOST', host)

    def test_single_label_host_is_refused_even_with_resolver(self) -> None:
        for host in ('intranet', 'singlelabel', '4294967296', '0x'):
            self.assertEqual(self.res(f'https://{host}/', resolver=_public)['code'], 'SINGLE_LABEL_HOST', host)

    def test_numeric_ipv4_shorthand_is_decoded_before_dns(self) -> None:
        for host in ('2130706433', '0x7f000001', '0x7f.0.0.1', '0177.0.0.1', '0177.0x0.0.01'):
            res = self.res(f'https://{host}/', resolver=_public)
            self.assertEqual((res['code'], res['host']), ('BLOCKED_LOOPBACK_IP', '127.0.0.1'), host)
        res = self.res('https://134744072/')  # decimal form of 8.8.8.8
        self.assertEqual((res['allowed'], res['host']), (True, PUBLIC_V4))
        # Top of the 32-bit range decodes to the broadcast address and is refused.
        res = self.res('https://4294967295/')
        self.assertEqual((res['allowed'], res['host']), (False, '255.255.255.255'))

    def test_partial_dotted_forms_are_not_trusted_without_a_resolver(self) -> None:
        for host in ('127.1', '10.1.1', '999.0.0.1'):
            res = self.res(f'https://{host}/')
            self.assertEqual(res['code'], 'DNS_RESOLVER_REQUIRED', host)
            self.assertFalse(res['allowed'])

    def test_ip_literal_hosts(self) -> None:
        self.assertEqual(self.res('https://[::1]:8443/x')['code'], 'BLOCKED_LOOPBACK_IP')
        self.assertFalse(self.res('https://[fe80::1%25eth0]/')['allowed'])
        self.assertEqual(self.res('https://169.254.169.254/latest')['allowed'], False)
        res = self.res(f'https://{PUBLIC_V4}/')
        self.assertEqual(res, {'allowed': True, 'code': 'OK', 'reason': 'Public routable IP allowed', 'host': PUBLIC_V4})

    def test_ip_literals_bypass_resolver(self) -> None:
        calls: list[str] = []
        res = self.res(f'https://{PUBLIC_V4}/', resolver=lambda h: calls.append(h) or ['127.0.0.1'])
        self.assertTrue(res['allowed'])
        self.assertEqual(calls, [])


class ValidateOutboundUrlDenylistTests(unittest.TestCase):
    def res(self, url: str, **kwargs) -> dict[str, object]:
        return egress.validate_outbound_url(url, **kwargs)

    def test_exact_host_rule(self) -> None:
        self.assertEqual(self.res('https://Hooks.Example.com./', extra_denylist=['hooks.example.com'])['code'], 'DENYLIST_HOST_MATCH')
        self.assertEqual(self.res('https://sub.hooks.example.com/', extra_denylist='hooks.example.com', resolver=_public)['code'], 'OK')

    def test_wildcard_rule_matches_apex_and_subdomains_only(self) -> None:
        for host in ('example.com', 'a.example.com', 'a.b.EXAMPLE.com'):
            self.assertEqual(self.res(f'https://{host}/', extra_denylist='*.example.com')['code'], 'DENYLIST_WILDCARD_MATCH', host)
        for host in ('notexample.com', 'example.com.evil.test', 'example.co'):
            self.assertEqual(self.res(f'https://{host}/', extra_denylist='*.example.com', resolver=_public)['code'], 'OK', host)

    def test_cidr_rule_applies_to_literals_shorthand_and_resolved_addresses(self) -> None:
        deny = '8.8.8.0/24'
        self.assertEqual(self.res(f'https://{PUBLIC_V4}/', extra_denylist=deny)['code'], 'DENYLIST_CIDR_MATCH')
        self.assertEqual(self.res('https://134744072/', extra_denylist=deny)['code'], 'DENYLIST_CIDR_MATCH')
        self.assertEqual(self.res('https://h.example.com/', extra_denylist=deny, resolver=_public)['code'], 'DENYLIST_CIDR_MATCH')
        self.assertEqual(self.res('https://h.example.com/', extra_denylist='9.9.9.0/24', resolver=_public)['code'], 'OK')

    def test_built_in_internal_host_wins_over_caller_rules(self) -> None:
        self.assertEqual(self.res('https://localhost/', extra_denylist='localhost')['code'], 'BLOCKED_INTERNAL_HOST')

    def test_malformed_denylist_raises_instead_of_returning(self) -> None:
        for deny in ('bad_host', '10.0.0.0/99', '*.a', ['ok.example', '\x00']):
            with self.assertRaises(egress.DenylistConfigError, msg=repr(deny)):
                self.res(f'https://{PUBLIC_V4}/', extra_denylist=deny)

    def test_invalid_url_is_reported_before_denylist_is_parsed(self) -> None:
        self.assertEqual(self.res('', extra_denylist='bad_host')['code'], 'INVALID_URL')
        self.assertEqual(self.res(None, extra_denylist='bad_host')['code'], 'INVALID_URL')


class ValidateOutboundUrlResolverTests(unittest.TestCase):
    URL = 'https://Hooks.Example.COM./notify'

    def test_resolver_required_when_absent(self) -> None:
        res = egress.validate_outbound_url(self.URL)
        self.assertEqual(res['code'], 'DNS_RESOLVER_REQUIRED')
        self.assertFalse(res['allowed'])
        self.assertEqual(res['host'], 'hooks.example.com')

    def test_resolver_receives_normalised_host_once(self) -> None:
        calls: list[str] = []
        res = egress.validate_outbound_url(self.URL, resolver=lambda h: calls.append(h) or [PUBLIC_V4, PUBLIC_V6])
        self.assertEqual(res, {'allowed': True, 'code': 'OK', 'reason': 'Outbound URL passed SSRF & denylist checks', 'host': 'hooks.example.com'})
        self.assertEqual(calls, ['hooks.example.com'])

    def test_resolver_accepts_any_iterable_of_addresses(self) -> None:
        for resolver in (lambda _h: iter([PUBLIC_V4]), lambda _h: (PUBLIC_V4,), lambda _h: [ipaddress.ip_address(PUBLIC_V4)]):
            self.assertTrue(egress.validate_outbound_url(self.URL, resolver=resolver)['allowed'])

    def test_empty_resolution_fails_closed(self) -> None:
        for resolver in (lambda _h: [], lambda _h: (), lambda _h: iter(())):
            self.assertEqual(egress.validate_outbound_url(self.URL, resolver=resolver)['code'], 'DNS_EMPTY')

    def test_resolver_errors_fail_closed_without_leaking_detail(self) -> None:
        def boom(_h: str) -> list[str]:
            raise RuntimeError('synthetic-internal-detail')

        for resolver, exc_name in ((boom, 'RuntimeError'), (lambda _h: None, 'TypeError'), (lambda _h: 5, 'TypeError')):
            res = egress.validate_outbound_url(self.URL, resolver=resolver)
            self.assertEqual(res['code'], 'DNS_RESOLUTION_FAILED')
            self.assertFalse(res['allowed'])
            self.assertTrue(str(res['reason']).endswith(exc_name))
            self.assertNotIn('synthetic-internal-detail', str(res['reason']))

    def test_any_bad_resolved_address_blocks_the_url(self) -> None:
        for bad in ('127.0.0.1', '10.20.30.40', '169.254.169.254', '::1', '100.64.0.1', 'not-an-ip'):
            res = egress.validate_outbound_url(self.URL, resolver=lambda _h, b=bad: [PUBLIC_V4, b])
            self.assertFalse(res['allowed'], bad)
            self.assertIn('DNS rebinding/denylist check failed for hooks.example.com', str(res['reason']))
            self.assertEqual(res['host'], 'hooks.example.com')
        res = egress.validate_outbound_url(self.URL, resolver=lambda _h: ['not-an-ip'])
        self.assertEqual(res['code'], 'INVALID_IP')


if __name__ == '__main__':
    unittest.main()
