import argparse
from datetime import datetime, timezone
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import install_worm_guard as installer


def _git(repo, *args):
    return subprocess.run(
        ['git', '-c', 'init.templateDir=', '-C', str(repo), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def _init_repo(root):
    _git(root, 'init', '-b', 'main')
    _git(root, 'config', 'user.name', 'Backup Test')
    _git(root, 'config', 'user.email', 'backup-test@example.invalid')
    _git(root, 'config', 'commit.gpgsign', 'false')
    target = root / 'readme.txt'
    target.write_text('clean\n', encoding='utf-8')
    _git(root, 'add', 'readme.txt')
    _git(root, 'commit', '-m', 'init')


class HookBackupRecoveryTests(unittest.TestCase):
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

    def test_install_auto_creates_verified_snapshot_and_restores_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            hook = repo / '.git' / 'hooks' / 'pre-push'
            backup = repo / '.git' / 'hooks' / 'pre-push.before-worm-guard'
            scanner = repo / '.git' / 'font-worm-guard.py'

            # Case 1: Fresh repo with no prior pre-push hook.
            installer.install(repo)
            self.assertTrue(hook.is_file())
            self.assertTrue(backup.is_file())
            self.assertTrue(scanner.is_file())

            snapshots = installer.list_backups(repo)
            self.assertEqual(len(snapshots), 1)
            self.assertTrue(snapshots[0]['valid'])
            self.assertEqual(snapshots[0]['reason'], 'pre-install')

            restored = installer.restore_backup(repo, snapshot_id=snapshots[0]['snapshotId'])
            self.assertEqual(restored['snapshotId'], snapshots[0]['snapshotId'])
            self.assertFalse(hook.exists())
            self.assertFalse(backup.exists())
            self.assertFalse(scanner.exists())

            # Case 2: Repo with an existing legacy pre-push hook.
            legacy_body = '#!/bin/sh\necho legacy-hook\n'
            hook.parent.mkdir(parents=True, exist_ok=True)
            hook.write_text(legacy_body, encoding='utf-8', newline='\n')
            hook.chmod(0o750)

            installer.install(repo)
            self.assertIn(installer.MARK, hook.read_text(encoding='utf-8'))
            # Re-install creates another verified snapshot.
            installer.install(repo)
            all_snaps = installer.list_backups(repo)
            self.assertEqual(len(all_snaps), 3)
            self.assertTrue(all(item['valid'] for item in all_snaps))

            # Restore the pre-install snapshot captured before installing over the legacy hook.
            legacy_snap_id = all_snaps[1]['snapshotId']
            installer.restore_backup(repo, snapshot_id=legacy_snap_id)
            self.assertEqual(hook.read_text(encoding='utf-8'), legacy_body)
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(hook.stat().st_mode), 0o750)
            self.assertFalse(backup.exists())
            self.assertFalse(scanner.exists())

    def test_same_second_backups_allocate_unique_ids_and_prune_only_after_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            fixed_time = datetime(2026, 12, 8, 18, 45, 0, tzinfo=timezone.utc)

            with mock.patch.object(installer, '_utc_now', return_value=fixed_time):
                s1 = installer.create_backup(repo, max_backups=2, reason='first')
                s2 = installer.create_backup(repo, max_backups=2, reason='second')
                s3 = installer.create_backup(repo, max_backups=2, reason='third')

            self.assertEqual(s1['snapshotId'], 'snap-20261208T184500Z-0001')
            self.assertEqual(s2['snapshotId'], 'snap-20261208T184500Z-0002')
            self.assertEqual(s3['snapshotId'], 'snap-20261208T184500Z-0003')
            self.assertEqual(s3['pruned'], [s1['snapshotId']])

            listed = installer.list_backups(repo)
            self.assertEqual([item['snapshotId'] for item in listed], [s3['snapshotId'], s2['snapshotId']])

            # If verify_backup fails during create_backup, older snapshots MUST NOT be pruned.
            with mock.patch.object(installer, '_utc_now', return_value=fixed_time):
                with mock.patch.object(installer, 'verify_backup', side_effect=ValueError('simulated corruption')):
                    with self.assertRaisesRegex(ValueError, 'simulated corruption'):
                        installer.create_backup(repo, max_backups=1, reason='failing')

            still_listed = installer.list_backups(repo)
            self.assertEqual([item['snapshotId'] for item in still_listed], [s3['snapshotId'], s2['snapshotId']])
            self.assertTrue(all(item['valid'] for item in still_listed))

    def test_verify_and_restore_fail_closed_on_tampering_and_leave_live_hook_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            hook = installer.install(repo)
            original_live_hook = hook.read_bytes()

            snap = installer.create_backup(repo, reason='installed-state')
            sid = snap['snapshotId']
            snap_dir = pathlib.Path(snap['snapshotPath'])

            # Tamper with backed-up pre-push bytes.
            bak_hook = snap_dir / 'pre-push.bak'
            bak_hook.write_bytes(b'#!/bin/sh\necho tampered\n')

            with self.assertRaisesRegex(ValueError, 'Size mismatch|SHA-256 digest mismatch'):
                installer.verify_backup(repo, snapshot_id=sid)

            with self.assertRaisesRegex(ValueError, 'Size mismatch|SHA-256 digest mismatch'):
                installer.restore_backup(repo, snapshot_id=sid)

            # Live hook must remain completely untouched after failed restore.
            self.assertEqual(hook.read_bytes(), original_live_hook)

            # list_backups must surface the invalid snapshot without crashing.
            listed = installer.list_backups(repo)
            by_id = {entry['snapshotId']: entry for entry in listed}
            self.assertFalse(by_id[sid]['valid'])
            self.assertTrue(by_id[sid]['error'])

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

    def test_backup_store_refuses_symlinks_and_world_writable_dirs(self):
        if os.name != 'posix':
            return
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            repo = base / 'repo'
            repo.mkdir()
            _init_repo(repo)

            # Symlinked custom backup directory refused.
            real_store = base / 'real-store'
            real_store.mkdir()
            linked_store = base / 'linked-store'
            try:
                linked_store.symlink_to(real_store, target_is_directory=True)
            except OSError:
                self.skipTest('symlinks not supported in environment')

            with self.assertRaisesRegex(ValueError, 'symlinked backup directory'):
                installer.create_backup(repo, backup_dir=linked_store)

            # World-writable backup store refused.
            old_mode = stat.S_IMODE(real_store.stat().st_mode)
            try:
                real_store.chmod(0o777)
                with self.assertRaisesRegex(ValueError, 'world-writable backup directory'):
                    installer.create_backup(repo, backup_dir=real_store)
            finally:
                real_store.chmod(old_mode)

            # Symlinked artifact inside snapshot refused on verify.
            snap = installer.create_backup(repo, backup_dir=real_store, reason='custom-dir')
            sid = snap['snapshotId']
            snap_dir = pathlib.Path(snap['snapshotPath'])
            outside = base / 'outside.txt'
            outside.write_text('secret', encoding='utf-8')
            (snap_dir / 'pre-push.bak').symlink_to(outside)
            with self.assertRaisesRegex(ValueError, 'Unexpected backup file'):
                installer.verify_backup(repo, snapshot_id=sid, backup_dir=real_store)
            (snap_dir / 'pre-push.bak').unlink()

            # Symlinked manifest inside snapshot refused on verify.
            real_manifest = snap_dir / 'manifest.json'
            moved_manifest = base / 'moved-manifest.json'
            moved_manifest.write_bytes(real_manifest.read_bytes())
            real_manifest.unlink()
            real_manifest.symlink_to(moved_manifest)
            with self.assertRaisesRegex(ValueError, 'symlinked backup manifest'):
                installer.verify_backup(repo, snapshot_id=sid, backup_dir=real_store)

    def test_cli_backup_list_verify_restore_and_error_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            repo = base / 'repo'
            repo.mkdir()
            _init_repo(repo)
            ext_store = base / 'dr-store'

            out = io.StringIO()
            err = io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                rc_backup = installer.main([str(repo), '--backup', '--backup-dir', str(ext_store), '--max-backups', '3'])
            self.assertEqual(rc_backup, 0)
            self.assertIn('Created verified backup snapshot: snap-', out.getvalue())

            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                rc_list = installer.main([str(repo), '--list-backups', '--backup-dir', str(ext_store)])
            self.assertEqual(rc_list, 0)
            self.assertIn('OK', out.getvalue())

            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                rc_verify = installer.main([str(repo), '--verify-backup', '--backup-dir', str(ext_store)])
            self.assertEqual(rc_verify, 0)
            self.assertIn('Verified backup snapshot: snap-', out.getvalue())

            # Install guard, then recover via CLI --restore from external backup dir.
            installer.install(repo)
            self.assertTrue((repo / '.git' / 'font-worm-guard.py').exists())

            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                rc_restore = installer.main([str(repo), '--restore', '--backup-dir', str(ext_store)])
            self.assertEqual(rc_restore, 0)
            self.assertIn('Restored verified backup snapshot: snap-', out.getvalue())
            self.assertFalse((repo / '.git' / 'font-worm-guard.py').exists())
            self.assertFalse((repo / '.git' / 'hooks' / 'pre-push').exists())

            # Invalid snapshot ID exits 2 without traceback.
            err = io.StringIO()
            with mock.patch('sys.stderr', err):
                rc_bad = installer.main([str(repo), '--verify-backup', '--snapshot', '../evil'])
            self.assertEqual(rc_bad, 2)
            self.assertNotIn('Traceback', err.getvalue())

            # --snapshot without --verify-backup or --restore exits 2 via argparse.
            with self.assertRaises(SystemExit) as ctx:
                with mock.patch('sys.stderr', io.StringIO()):
                    installer.main([str(repo), '--snapshot', 'snap-20261208T184000Z-0001'])
            self.assertEqual(ctx.exception.code, 2)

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

    def test_restore_backup_is_transactional_on_mid_restore_write_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / 'repo'
            repo.mkdir()
            _init_repo(repo)
            installer.install(repo)
            snap = installer.create_backup(repo, reason='tx-test')
            sid = snap['snapshotId']
            hook = repo / '.git' / 'hooks' / 'pre-push'
            scanner = repo / '.git' / 'hooks' / 'font-worm-guard.py'
            hook.write_text('#!/bin/sh\necho mutated-hook\n', encoding='utf-8')
            scanner.write_text('# mutated-scanner\n', encoding='utf-8')
            mutated_hook = hook.read_bytes()
            mutated_scanner = scanner.read_bytes()

            real_write = installer._atomic_write_bytes
            calls = {'n': 0}

            def fail_on_second(path, data, mode):
                calls['n'] += 1
                if calls['n'] == 2:
                    raise OSError('injected write failure')
                return real_write(path, data, mode)

            with mock.patch.object(installer, '_atomic_write_bytes', side_effect=fail_on_second):
                with self.assertRaisesRegex(OSError, 'injected write failure'):
                    installer.restore_backup(repo, snapshot_id=sid)

            self.assertEqual(hook.read_bytes(), mutated_hook)
            self.assertEqual(scanner.read_bytes(), mutated_scanner)


if __name__ == '__main__':
    unittest.main()
