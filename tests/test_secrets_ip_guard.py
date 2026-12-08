"""Unit and CLI integration tests for offline Secrets & IP Denylist Guard."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

import audit_trail
import scorecard_monitor
import secrets_ip_guard as sec
import worm_guard


def _invoke(fn, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


class SecretsAndIpDenylistTests(unittest.TestCase):
    def test_clean_repo_passes_offline_directory_and_blob_scans(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[1]
        rc, out, err = _invoke(sec.main, ['--dir', str(repo_root), '--json'])
        self.assertEqual(rc, 0, f'{err}\n{out}')
        payload = json.loads(out)
        self.assertTrue(payload['clean'])
        self.assertEqual(payload['directoryScan']['findings'], [])

        rc_wg, _, err_wg = _invoke(worm_guard.main, ['--repo', str(repo_root), '--ref', 'HEAD', '--secrets-scan'])
        self.assertEqual(rc_wg, 0, err_wg)

    def test_detects_secrets_env_files_symlinks_oversized_and_redacts_output(self) -> None:
        fake_gh = 'ghp_' + 'AbCdEf1234567890abcd'
        fake_aws = 'AKIA' + '1234567890ABCDEF'
        fake_priv = '-----BEGIN ' + 'PRIVATE KEY-----'
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            outside = root / 'outside.txt'
            outside.write_text('harmless')
            scan_dir = root / 'project'
            scan_dir.mkdir()
            (scan_dir / '.env.example').write_text('API_TOKEN=change-me\n')
            (scan_dir / '.env.production').write_text('REAL_VAR=1\n')
            (scan_dir / 'app.ts').write_text(f'const gh = "{fake_gh}";\nconst aws = "{fake_aws}";\n// {fake_priv} template\n')
            (scan_dir / 'huge.txt').write_text('x' * 256)
            os.symlink(outside, scan_dir / 'escape.txt')

            rc, out, _ = _invoke(sec.main, [
                '--dir', str(scan_dir), '--max-file-bytes', '128',
                '--content-denylist', 'forbidden-codename', '--json',
            ])
            self.assertEqual(rc, 1)
            self.assertNotIn(fake_gh, out)
            self.assertNotIn(fake_aws, out)
            payload = json.loads(out)
            rules = {item['rule'] for item in payload['directoryScan']['findings']}
            for expected in ('tracked-env-file', 'github-token', 'aws-access-key', 'private-key-header', 'oversized-file-fail-closed', 'symlink-file-rejected'):
                self.assertIn(expected, rules)
            self.assertEqual(payload['directoryScan']['skippedOversizedFiles'], ['huge.txt'])

            rc_bad_term, _, err_bad = _invoke(sec.main, ['--dir', str(scan_dir), '--content-denylist', 'ab'])
            self.assertEqual(rc_bad_term, 2)
            self.assertIn('rejected fail-closed', err_bad)

    def test_outbound_url_ssrf_ip_denylist_and_dns_rebinding_fail_closed(self) -> None:
        for url in (
            'http://example.com/hook', 'https://' + 'user:pass' + '@example.com/hook', 'https://example.com/hook?api_key=abc',
            'https://example.com/hook?%61pi_key=abc', 'https://example.com/hook?api%5Fkey=abc', 'https://example.com/hook?%2574oken=abc',
            'https://example.com/hook?%2525252561pi_key=abc', 'https://example.com/hook?%' + ('25' * 20) + '61pi_key=abc',
            'https://127.0.0.1/webhook', 'https://[::1]/webhook', 'https://[::ffff:169.254.169.254]/latest/meta-data/',
            'https://169.254.169.254/latest/meta-data/', 'https://10.0.0.1/internal', 'https://100.64.0.1/cgnat',
            'https://[fd00::1]/ula', 'https://2130706433/decimal-loopback', 'https://metadata.google.internal/computeMetadata',
            'https://collector.internal/api', 'https://singlelabel/hook',
        ):
            res = sec.validate_outbound_url(url)
            self.assertFalse(res['allowed'], f'Expected {url} to be blocked, got {res}')

        unverified = sec.validate_outbound_url('https://hooks.example.com/notify')
        self.assertFalse(unverified['allowed'])
        self.assertEqual(unverified['code'], 'DNS_RESOLVER_REQUIRED')

        self.assertTrue(sec.validate_outbound_url('https://93.184.216.34/notify')['allowed'])
        self.assertFalse(sec.validate_outbound_url('https://hooks.example.com/notify', extra_denylist='*.example.com', resolver=lambda _host: ['93.184.216.34'])['allowed'])
        for rebind_ip in ('169.254.169.254', '10.20.30.40', '127.0.0.1', '::1'):
            self.assertFalse(sec.validate_outbound_url('https://hooks.example.com/notify', resolver=lambda _host, ip=rebind_ip: [ip])['allowed'])
        self.assertEqual(sec.validate_outbound_url('https://hooks.example.com/notify', resolver=lambda _host: (_ for _ in ()).throw(OSError('offline')))['code'], 'DNS_RESOLUTION_FAILED')
        self.assertTrue(sec.validate_outbound_url('https://hooks.example.com/notify', resolver=lambda _host: ['93.184.216.34'])['allowed'])

        rc_bad_cidr, _, err_cidr = _invoke(sec.main, ['--check-url', 'https://hooks.example.com/notify', '--ip-denylist', '10.0.0.0/99'])
        self.assertEqual(rc_bad_cidr, 2)
        self.assertIn('DenylistConfigError', err_cidr)

    def test_audit_scorecard_and_worm_guard_cli_integration(self) -> None:
        fake_stripe = 'sk_' + 'live_' + '1234567890abcdef'
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / 'repo'
            repo.mkdir()
            for cmd in (['init', '-q', '-b', 'main'], ['config', 'user.email', 'sec-test@example.invalid'], ['config', 'user.name', 'Sec Test'], ['config', 'commit.gpgsign', 'false']):
                subprocess.run(['git', '-c', 'init.templateDir=', '-C', str(repo), *cmd], check=True)
            (repo / 'README.md').write_text('# Demo\n')
            subprocess.run(['git', '-C', str(repo), 'add', 'README.md'], check=True)
            subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-m', 'init'], check=True)

            ledger, audit_log = root / 'scorecard.json', root / 'audit.jsonl'
            rc_unres, _, _ = _invoke(sec.main, ['--check-url', 'https://hooks.example.com/alert', '--json'])
            self.assertEqual(rc_unres, 1)
            rc_ok, _, err_ok = _invoke(sec.main, ['--dir', str(repo), '--check-url', 'https://hooks.example.com/alert', '--resolved-ip', '93.184.216.34', '--scorecard-ledger', str(ledger), '--department', 'security', '--audit-log', str(audit_log), '--json'])
            self.assertEqual(rc_ok, 0, err_ok)
            self.assertEqual(audit_trail.verify_audit_trail(audit_log)['entryCount'], 1)
            self.assertEqual(scorecard_monitor.build_department_scorecard(scorecard_monitor.load_scorecard_ledger(ledger))['status'], 'GREEN')

            (repo / 'config.json').write_text(json.dumps({'apiKey': fake_stripe}))
            subprocess.run(['git', '-C', str(repo), 'add', 'config.json'], check=True)
            subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-m', 'leak secret'], check=True)

            rc_blk, out_blk, _ = _invoke(worm_guard.main, ['--repo', str(repo), '--ref', 'HEAD', '--secrets-scan', '--scorecard-ledger', str(ledger), '--department', 'security', '--audit-log', str(audit_log)])
            self.assertEqual(rc_blk, 1)
            self.assertIn('secrets:api-secret-key', out_blk)
            self.assertNotIn(fake_stripe, out_blk)
            self.assertEqual(audit_trail.load_audit_events(audit_log)[-1].outcome, 'BLOCKED')


if __name__ == '__main__':
    unittest.main()
