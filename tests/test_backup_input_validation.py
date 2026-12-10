"""Input validation for hook backups: snapshot ids, CLI counts, and manifest contents.

Split from test_hook_backup_recovery.py, which keeps the install, restore and
backup-store lifecycle tests.
"""

import argparse
from datetime import datetime, timezone
import json
import pathlib
import tempfile
import unittest

import install_worm_guard as installer
try:
    from tests._backup_fixtures import _init_repo
except ModuleNotFoundError:  # unittest discover -s tests puts tests/ itself on sys.path
    from _backup_fixtures import _init_repo


class BackupInputValidationTests(unittest.TestCase):
    def test_validate_snapshot_id_rejects_malformed_dates_traversal_and_non_ascii(self):
        sid, dt = installer.validate_snapshot_id('snap-20261208T184000Z-0001')
        self.assertEqual(sid, 'snap-20261208T184000Z-0001')
        self.assertEqual(dt, datetime(2026, 12, 8, 18, 40, 0, tzinfo=timezone.utc))

        bad_ids = (
            None,
            12345,
            ['snap-20261208T184000Z-0001'],
            '',
            '  snap-20261208T184000Z-0001',
            'snap-20261208T184000Z-0001\n',
            '../snap-20261208T184000Z-0001',
            'snap-20261208T184000Z-0001/..',
            'snap-20261208T184000Z-0000',
            'snap-00000101T000000Z-0001',
            'snap-20260230T120000Z-0001',
            'snap-20261301T120000Z-0001',
            'snap-20261208T250000Z-0001',
            'snap-\u0662\u0660\u0662\u0666\u0661\u0662\u0660\u0668T\u0661\u0662\u0660\u0660\u0660\u0660Z-\u0660\u0660\u0660\u0661',
        )
        for bad in bad_ids:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    installer.validate_snapshot_id(bad)

        self.assertEqual(installer.parse_positive_int('5'), 5)
        for bad_raw in ('0', '-2', 'abc', '\u0662', ''):
            with self.subTest(bad_raw=bad_raw):
                with self.assertRaises(argparse.ArgumentTypeError):
                    installer.parse_positive_int(bad_raw)

    def test_verify_rejects_malformed_manifests_prototype_keys_and_bad_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            installer.install(repo)
            snap = installer.create_backup(repo, reason='baseline')
            sid = snap['snapshotId']
            snap_dir = pathlib.Path(snap['snapshotPath'])
            manifest_path = snap_dir / 'manifest.json'
            good_manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

            # 1. Truncated JSON
            manifest_path.write_text('{not-json', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Corrupted backup manifest'):
                installer.verify_backup(repo, snapshot_id=sid)

            # 2. Extra/prototype artifact key
            bad_proto = json.loads(json.dumps(good_manifest))
            bad_proto['artifacts']['__proto__'] = {'existed': False, 'backupFile': None, 'sha256': None, 'size': 0, 'mode': None}
            manifest_path.write_text(json.dumps(bad_proto), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'expected artifact keys'):
                installer.verify_backup(repo, snapshot_id=sid)

            # 3. Path-escaping backupFile
            bad_path = json.loads(json.dumps(good_manifest))
            bad_path['artifacts']['pre-push']['backupFile'] = '../escape.bak'
            manifest_path.write_text(json.dumps(bad_path), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Unexpected backupFile'):
                installer.verify_backup(repo, snapshot_id=sid)

            # 4. World-writable, unreadable, or boolean mode
            for bad_mode in (0o777, 0o000, True, -1):
                bad_m = json.loads(json.dumps(good_manifest))
                bad_m['artifacts']['pre-push']['mode'] = bad_mode
                manifest_path.write_text(json.dumps(bad_m), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'Invalid file mode'):
                    installer.verify_backup(repo, snapshot_id=sid)

            # 5. Unexpected stray file for absent artifact
            manifest_path.write_text(json.dumps(good_manifest), encoding='utf-8')
            # Restore good manifest and verify passes again
            self.assertEqual(installer.verify_backup(repo, snapshot_id=sid)['snapshotId'], sid)

            # Test max_backups boundary validation
            for bad_max in (0, -3, True, False, 1.5, '2'):
                with self.subTest(bad_max=bad_max):
                    with self.assertRaises(ValueError):
                        installer.create_backup(repo, max_backups=bad_max)

    def test_verify_backup_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            bdir = pathlib.Path(tmp) / 'backups'
            installer.install(repo, backup_dir=bdir)
            snap = installer.create_backup(repo, backup_dir=bdir, reason='dup-key-test')
            sid = snap['snapshotId']
            manifest_path = bdir / sid / 'manifest.json'
            raw = manifest_path.read_text(encoding='utf-8')
            dup = raw.replace('"reason": "dup-key-test"', '"reason": "a", "reason": "dup-key-test"', 1)
            if dup == raw:
                dup = raw.replace('"reason":"dup-key-test"', '"reason":"a","reason":"dup-key-test"', 1)
            manifest_path.write_text(dup, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate JSON key'):
                installer.verify_backup(repo, snapshot_id=sid, backup_dir=bdir)


if __name__ == '__main__':
    unittest.main()
