# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Ownership and interruption proofs for privileged account removal."""
from contextlib import ExitStack
import copy
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from deploy import uninstall_hub as hub

accounts = hub.accounts


class ServiceAccountsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / 'accounts'
        self.registry = self.directory / 'ownership.json'
        self.users = {}
        self.groups = {}
        self.calls = []
        self.fail_after_userdel = False
        self.fail_after_groupdel = False
        self.auto_delete_group = False
        self.running = set()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(accounts, 'DIRECTORY', self.directory))
        self.stack.enter_context(patch.object(accounts, 'REGISTRY', self.registry))
        self.stack.enter_context(patch.object(accounts, 'private_directory', side_effect=self.private_directory))
        original_fstat = os.fstat

        def root_stat(fd):
            info = original_fstat(fd)
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)

        self.stack.enter_context(patch.object(accounts.os, 'fstat', side_effect=root_stat))
        self.stack.enter_context(patch.object(accounts.os, 'geteuid', return_value=0))
        self.stack.enter_context(patch.object(accounts.pwd, 'getpwnam', side_effect=self.get_user))
        self.stack.enter_context(patch.object(accounts.pwd, 'getpwall', side_effect=lambda: list(self.users.values())))
        self.stack.enter_context(patch.object(accounts.grp, 'getgrnam', side_effect=self.get_group))
        self.stack.enter_context(patch.object(accounts.grp, 'getgrall', side_effect=lambda: list(self.groups.values())))
        self.stack.enter_context(patch.object(accounts.os, 'getgrouplist', side_effect=lambda _name, gid: [gid]))
        self.stack.enter_context(patch.object(accounts, 'shadow', side_effect=lambda name: (
            hashlib.sha256(('locked:' + name).encode()).hexdigest(), True)))
        self.stack.enter_context(patch.object(accounts, 'processes', side_effect=lambda uid: [123] if uid in self.running else []))
        self.stack.enter_context(patch.object(accounts, 'group_processes', return_value=[]))
        self.stack.enter_context(patch.object(accounts, 'execute', side_effect=self.command))

    def private_directory(self, *, create):
        if create:
            self.directory.mkdir(mode=0o700, exist_ok=True)
        return self.directory.exists()

    def get_user(self, name):
        if name not in self.users:
            raise KeyError(name)
        return self.users[name]

    def get_group(self, name):
        if name not in self.groups:
            raise KeyError(name)
        return self.groups[name]

    def add_group(self, name, gid, members=()):
        self.groups[name] = grp.struct_group((name, 'x', gid, list(members)))

    def add_user(self, name, uid, gid, *, home='/nonexistent', comment='legacy', shell=accounts.SHELL):
        self.users[name] = pwd.struct_passwd((name, 'x', uid, gid, comment, home, shell))

    def command(self, *argv, timeout=60):
        self.calls.append(argv)
        name = argv[-1]
        if argv[0] == 'groupadd':
            proof = accounts.load()['groups'][name]
            self.assertIsNone(proof['gid'], 'creation intent must precede groupadd')
            gid = int(argv[argv.index('--gid') + 1]) if '--gid' in argv else 991 + len(self.groups)
            self.add_group(name, gid)
        elif argv[0] == 'useradd':
            proof = accounts.load()['users'][name]
            self.assertIsNone(proof['uid'], 'creation intent must precede useradd')
            uid = int(argv[argv.index('--uid') + 1]) if '--uid' in argv else 992 + len(self.users)
            self.add_user(name, uid, int(argv[argv.index('--gid') + 1]),
                          home=argv[argv.index('--home-dir') + 1], comment=argv[argv.index('--comment') + 1])
        elif argv[0] == 'userdel':
            self.assertEqual(len(argv), 2, 'never delete user files with -r')
            self.users.pop(name)
            for group_name, entry in list(self.groups.items()):
                self.add_group(group_name, entry.gr_gid, [member for member in entry.gr_mem if member != name])
            if self.auto_delete_group:
                self.groups.pop(name, None)
            if self.fail_after_userdel:
                self.fail_after_userdel = False
                raise subprocess.CalledProcessError(1, argv)
        elif argv[0] == 'groupdel':
            self.assertEqual(len(argv), 2)
            self.groups.pop(name)
            if self.fail_after_groupdel:
                self.fail_after_groupdel = False
                raise subprocess.CalledProcessError(1, argv)
        else:
            self.fail(f'unexpected account command: {argv}')
        return b''

    def fresh(self):
        for role in ('hub', 'web', 'shell', 'journal'):
            accounts.ensure_fixed(role)
        accounts.ensure_agent()
        accounts.ensure_group()

    def cleanup(self, plan):
        saved = []
        accounts.cleanup(plan, self.command, lambda: saved.append(copy.deepcopy(plan)))
        accounts.cleanup_registry(plan)
        return saved

    def test_fresh_install_removes_all_five_users_six_groups_and_registry(self):
        self.fresh()
        self.assertEqual(len(self.users), 5)
        self.assertEqual(len(self.groups), 6)
        plan = accounts.review()
        self.assertEqual(len(plan['users']), 5)
        self.assertEqual(len(plan['groups']), 6)
        self.assertFalse(plan['preserved'])
        self.assertEqual(accounts.parse_plan(json.loads(json.dumps(plan))), plan)
        self.cleanup(plan)
        self.assertEqual((self.users, self.groups), ({}, {}))
        self.assertFalse(self.directory.exists())

    def test_ensure_is_idempotent_and_preserves_installation_nonce(self):
        accounts.ensure_fixed('hub')
        before = self.registry.read_bytes()
        calls = len(self.calls)
        accounts.ensure_fixed('hub')
        self.assertEqual(self.registry.read_bytes(), before)
        self.assertEqual(len(self.calls), calls)

    def test_preexisting_matching_accounts_are_not_silently_adopted(self):
        self.add_group('sovagrid-hub', 10001)
        self.add_user('sovagrid-hub', 10001, 10001)
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        self.assertFalse(plan['users'])
        self.assertFalse(plan['groups'])
        self.assertIn('нет доказательства', plan['preserved'][0]['reason'])
        self.assertEqual(self.users['sovagrid-hub'].pw_gecos, 'legacy')

    def test_created_user_with_foreign_primary_group_is_preserved(self):
        self.add_group('sovagrid-hub', 10001)
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        self.assertFalse(plan['users'])
        self.assertFalse(plan['groups'])
        self.assertIn('основная группа', plan['preserved'][0]['reason'])

    def test_foreign_uid_or_gid_conflicts_prevent_creation(self):
        self.add_user('unrelated', 10001, 10001)
        with self.assertRaisesRegex(accounts.AccountError, 'UID 10001'):
            accounts.ensure_fixed('hub')
        self.assertFalse(any(call[0] == 'useradd' for call in self.calls))
        self.users.clear()
        self.groups.clear()
        self.directory.rename(self.root / 'old-ledger')
        self.add_group('unrelated', 10001)
        with self.assertRaisesRegex(accounts.AccountError, 'GID 10001'):
            accounts.ensure_fixed('hub')

    def test_partial_group_creation_is_not_adopted_after_lost_reply(self):
        record = accounts.load()
        record['groups']['sovagrid-hub'] = {'gid': None}
        accounts.save(record)
        self.add_group('sovagrid-hub', 10001)
        with self.assertRaisesRegex(accounts.AccountError, 'Незавершённое'):
            accounts.ensure_fixed('hub')
        self.assertFalse(accounts.review()['groups'])

    def test_user_creation_nonce_can_reconcile_lost_reply(self):
        accounts.ensure_fixed('hub')
        record = accounts.load()
        record['users']['sovagrid-hub']['uid'] = None
        accounts.save(record)
        calls = len(self.calls)
        accounts.ensure_fixed('hub')
        self.assertEqual(accounts.load()['users']['sovagrid-hub']['uid'], 10001)
        self.assertEqual(len(self.calls), calls)

    def test_identity_drift_is_preserved_and_in_use_uid_prevents_deletion(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        self.running.add(10001)
        accounts.check(plan)  # preview may run while the owned service is alive
        with self.assertRaisesRegex(accounts.AccountError, 'процессами'):
            accounts.cleanup(plan, self.command, lambda: None)
        self.running.clear()
        self.add_user('sovagrid-hub', 10001, 10001, comment='changed')
        with self.assertRaisesRegex(accounts.AccountError, 'изменился'):
            accounts.check(plan, stopped=True)
        self.assertFalse(accounts.review()['users'])

    def test_foreign_members_and_numeric_aliases_block_group_removal(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        self.add_group('alias', 10001)
        with self.assertRaisesRegex(accounts.AccountError, 'Группа изменилась'):
            accounts.check(plan)
        self.groups.pop('alias')
        self.add_user('foreign', 23001, 10001)
        with self.assertRaisesRegex(accounts.AccountError, 'другой пользователь'):
            accounts.check(plan)
        self.assertFalse(accounts.review()['users'])

    def test_supplementary_journal_membership_is_supported_and_fingerprinted(self):
        accounts.ensure_fixed('journal')
        self.add_group('systemd-journal', 190, ['sovagrid-journal'])
        plan = accounts.review()
        self.assertEqual(len(plan['users']), 1)
        self.cleanup(plan)
        self.assertEqual(self.groups['systemd-journal'].gr_mem, [])
        self.assertNotIn('sovagrid-journal', self.groups)

    def test_userdel_success_with_lost_reply_resumes_from_durable_intent(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        persisted = []
        self.fail_after_userdel = True
        with self.assertRaises(subprocess.CalledProcessError):
            accounts.cleanup(plan, self.command, lambda: persisted.append(copy.deepcopy(plan)))
        self.assertEqual(persisted[-1]['pending_user'], 'sovagrid-hub')
        restored = accounts.parse_plan(json.loads(json.dumps(persisted[-1])))
        self.cleanup(restored)
        self.assertFalse(self.users)
        self.assertFalse(self.groups)
        self.assertEqual(sum(call[0] == 'userdel' for call in self.calls), 1)

    def test_private_primary_group_removed_by_userdel_is_retry_safe(self):
        accounts.ensure_fixed('hub')
        self.auto_delete_group = True
        self.cleanup(accounts.review())
        self.assertFalse(self.users)
        self.assertFalse(self.groups)
        self.assertFalse(any(call[0] == 'groupdel' for call in self.calls))

    def test_unrecorded_disappearance_or_uid_reuse_cannot_be_treated_as_our_delete(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        self.users.clear()
        with self.assertRaisesRegex(accounts.AccountError, 'изменился'):
            accounts.check(plan)
        plan['pending_user'] = 'sovagrid-hub'
        self.add_user('foreign', 10001, 23000)
        with self.assertRaisesRegex(accounts.AccountError, 'UID снова занят'):
            accounts.check(plan)

    def test_hub_only_with_external_agent_keeps_shared_users_and_groups(self):
        self.fresh()
        plan = accounts.review(shared_agent=True, remove_legacy=True)
        self.assertEqual({item['name'] for item in plan['users']}, {'sovagrid-hub', 'sovagrid-web'})
        self.cleanup(plan)
        self.assertEqual(set(self.users), {'sovagrid', 'sovagrid-shell', 'sovagrid-journal'})
        self.assertEqual(set(accounts.load()['users']), set(self.users))
        self.assertTrue(self.registry.exists())
        # Repeated cleanup after a crash following the atomic registry replacement.
        accounts.cleanup_registry(plan)

    def test_hub_only_without_external_agent_removes_its_new_agent_identity(self):
        accounts.ensure_fixed('hub')
        accounts.ensure_fixed('web')
        accounts.ensure_agent()
        self.cleanup(accounts.review(shared_agent=False))
        self.assertFalse(self.users)
        self.assertFalse(self.groups)

    def test_local_profiles_are_owned_separately_and_reject_nonempty_group_before_useradd(self):
        for role in ('local', 'local-shell'):
            accounts.ensure_dynamic(role)
        plan = accounts.review(shared_agent=True)
        self.assertEqual({item['name'] for item in plan['users']}, {'sovagrid-local', 'sovagrid-local-shell'})
        self.cleanup(plan)
        self.add_group('sovagrid-local', 991, ['foreign'])
        with self.assertRaisesRegex(accounts.AccountError, 'содержит участников'):
            accounts.ensure_dynamic('local')
        self.assertNotIn('sovagrid-local', self.users)

    def test_explicit_legacy_plan_is_marked_and_still_validates_canonical_identity(self):
        self.add_group('sovagrid-hub', 10001)
        self.add_user('sovagrid-hub', 10001, 10001)
        plan = accounts.review(remove_legacy=True)
        self.assertEqual(plan['users'][0]['source'], 'legacy')
        accounts.parse_plan(json.loads(json.dumps(plan)))
        self.cleanup(plan)
        self.assertFalse(self.users)
        self.add_group('sovagrid-web', 10002)
        self.add_user('sovagrid-web', 10002, 10002, home='/home/real-person')
        self.assertFalse(accounts.review(remove_legacy=True)['users'])

    def test_recovery_plan_rejects_forged_profiles_and_provenance(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        for key, value in (('name', 'root'), ('uid', 0), ('comment', 'forged'), ('locked', False)):
            broken = copy.deepcopy(plan)
            broken['users'][0][key] = value
            with self.subTest(key=key), self.assertRaises(accounts.AccountError):
                accounts.parse_plan(broken)
        broken = copy.deepcopy(plan)
        broken['groups'][0]['gid'] = 1
        with self.assertRaises(accounts.AccountError):
            accounts.parse_plan(broken)

    def test_review_never_serializes_shadow_password_material(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        raw = json.dumps(plan)
        self.assertIn('shadow_sha256', raw)
        self.assertNotIn('locked:sovagrid-hub', raw)
        self.assertNotIn('pw_passwd', raw)

    def test_registry_replacement_or_foreign_entry_blocks_final_cleanup(self):
        accounts.ensure_fixed('hub')
        plan = accounts.review()
        accounts.cleanup(plan, self.command, lambda: None)
        record = accounts.load()
        record['nonce'] = '0' * 32
        accounts.save(record)
        with self.assertRaisesRegex(accounts.AccountError, 'Журнал аккаунтов изменился'):
            accounts.cleanup_registry(plan)

    def test_recovery_v2_preserves_workspace_before_deletion_and_resumes_lost_reply(self):
        accounts.ensure_agent()
        plan = accounts.review()
        workspace = self.root / 'sovagrid-agent'
        workspace.mkdir(mode=0o700)
        content = workspace / 'files'
        content.write_bytes(b'private user workspace')
        content.chmod(0o400)
        before = content.stat()
        source = self.root / 'source'
        source.mkdir()
        backups = self.root / 'data' / 'backups'
        backups.mkdir(parents=True, mode=0o700)
        (backups / 'archive').write_bytes(b'backup')
        state_path = self.root / 'uninstall-recovery.json'
        mountinfo = self.root / 'mountinfo'
        mountinfo.write_text('')
        with ExitStack() as stack:
            stack.enter_context(patch.object(hub.recovery.os, 'geteuid', return_value=os.getuid()))
            stack.enter_context(patch.object(hub.recovery, 'STATE', state_path))
            stack.enter_context(patch.object(hub.recovery, 'MOUNTINFO', mountinfo))
            stack.enter_context(patch.object(hub.recovery.installed, 'public_path',
                                              side_effect=lambda path, **_kw: Path(path).read_bytes()))
            state = hub.recovery.prepare([], [source], [workspace], backups, None, plan)
            self.assertEqual(state['version'], 2)
            self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)
            destination = Path(state['retained'][0]['destination'])

            def command(*argv, timeout=60):
                if argv[0] == 'userdel':
                    self.assertFalse(workspace.exists())
                    self.assertEqual(stat.S_IMODE(destination.parent.stat().st_mode), 0o700)
                    self.assertEqual((destination / 'files').stat().st_ino, before.st_ino)
                if argv[0] == 'systemctl':
                    return b''
                return self.command(*argv, timeout=timeout)

            self.fail_after_userdel = True
            with self.assertRaises(subprocess.CalledProcessError):
                hub.recovery.complete(state, command)
            pending = hub.recovery.read_state()
            self.assertEqual(pending['accounts']['pending_user'], 'sovagrid')
            self.assertTrue(source.exists())
            hub.recovery.complete(pending, command)
            after = (destination / 'files').stat()
            self.assertEqual((after.st_ino, stat.S_IMODE(after.st_mode)),
                             (before.st_ino, stat.S_IMODE(before.st_mode)))
            self.assertEqual((destination / 'files').read_bytes(), b'private user workspace')
            self.assertFalse(source.exists())
            self.assertFalse(state_path.exists())
            self.assertFalse(self.registry.exists())
            self.assertTrue(any((Path(entry['destination']) / 'archive').read_bytes() == b'backup'
                                for entry in pending['retained'] if Path(entry['destination']).name == 'backups'))

    def test_hub_review_adds_full_agent_and_shell_workspaces_to_retention(self):
        self.fresh()
        agent_path = self.root / 'agent-workspace'
        shell_path = self.root / 'shell-workspace'
        agent_path.mkdir(mode=0o700)
        shell_path.mkdir(mode=0o700)
        # Real ownership is checked by the root Linux fixture; local paths belong
        # to this test runner and are represented as root in this focused proof.
        original = Path.lstat
        def root_info(path):
            fields = list(original(path))
            fields[4] = 0
            return os.stat_result(fields)
        with patch.object(accounts, 'WORKSPACES', {'sovagrid': agent_path, 'sovagrid-shell': shell_path}), \
             patch.object(Path, 'lstat', root_info):
            self.assertEqual(set(accounts.retained_paths(accounts.review())), {agent_path, shell_path})

    def test_group_process_in_use_stops_before_any_account_is_deleted(self):
        accounts.ensure_fixed('hub')
        with patch.object(accounts, 'group_processes', return_value=[999]):
            with self.assertRaisesRegex(accounts.AccountError, 'Группа ещё используется'):
                accounts.cleanup(accounts.review(), self.command, lambda: None)
        self.assertIn('sovagrid-hub', self.users)

    def test_tunnel_group_preview_requires_existing_enrollment_provenance(self):
        ledger = unittest.mock.Mock()
        ledger.hub_state.return_value = {'accounts': {}, 'group': None}
        self.add_group('sovagrid-tunnel', 64200)
        self.assertIsNone(hub.reviewed_tunnel_group(ledger))
        ledger.hub_state.return_value = {'accounts': {'sg-tunnel': {'uid': 64201}},
                                         'group': {'name': 'sovagrid-tunnel', 'gid': 64200}}
        self.add_user('sg-tunnel', 64201, 64200)
        plan = hub.reviewed_tunnel_group(ledger)
        self.assertEqual(plan, {'name': 'sovagrid-tunnel', 'gid': 64200, 'pending': False, 'removed': False})
        self.add_user('foreign', 22001, 64200)
        with self.assertRaisesRegex(hub.UninstallError, 'другой пользователь'):
            hub.reviewed_tunnel_group(ledger)
        self.users.pop('foreign')
        self.add_group('sovagrid-tunnel', 64200, ['foreign'])
        with self.assertRaisesRegex(hub.UninstallError, 'не соответствует'):
            hub.reviewed_tunnel_group(ledger)

    def test_tunnel_group_checks_drift_primary_users_and_running_gids_after_stop(self):
        self.add_group('sovagrid-tunnel', 64200)
        record = {'name': 'sovagrid-tunnel', 'gid': 64200, 'pending': False, 'removed': False}
        self.add_user('foreign', 22001, 64200)
        with self.assertRaisesRegex(hub.recovery.RecoveryError, 'другой пользователь'):
            hub.recovery.check_tunnel_group(record)
        self.users.clear()
        self.add_group('sovagrid-tunnel', 64201)
        with self.assertRaisesRegex(hub.recovery.RecoveryError, 'изменилась'):
            hub.recovery.check_tunnel_group(record)
        self.add_group('sovagrid-tunnel', 64200)
        with patch.object(accounts, 'group_processes', return_value=[999]):
            with self.assertRaisesRegex(hub.recovery.RecoveryError, 'процесс'):
                hub.recovery.check_tunnel_group(record)
        self.assertIn('sovagrid-tunnel', self.groups)

    def test_tunnel_group_lost_groupdel_reply_resumes_before_removing_ledger(self):
        self.add_group('sovagrid-tunnel', 64200)
        record = {'name': 'sovagrid-tunnel', 'gid': 64200, 'pending': False, 'removed': False}
        ledger_path = self.root / 'hub-enrollment'
        ledger_path.mkdir()
        (ledger_path / 'state.json').write_text('existing enrollment proof')
        mountinfo = self.root / 'mountinfo'
        mountinfo.write_text('')
        with patch.object(hub.recovery, 'STATE', self.root / 'recovery.json'), \
             patch.object(hub.recovery, 'MOUNTINFO', mountinfo), \
             patch.object(hub.recovery.installed, 'public_path', side_effect=lambda path, **_kw: Path(path).read_bytes()):
            state = hub.recovery.prepare([], [ledger_path], [], self.root / 'absent-backups',
                                         None, tunnel_group=record)
            self.fail_after_groupdel = True
            with self.assertRaises(subprocess.CalledProcessError):
                hub.recovery.complete(state, self.command)
            self.assertTrue(ledger_path.exists())
            state = hub.recovery.read_state()
            self.assertTrue(state['tunnel_group']['pending'])
            self.assertFalse(state['tunnel_group']['removed'])
            self.add_group('foreign', 64200)
            with self.assertRaisesRegex(hub.recovery.RecoveryError, 'GID занят'):
                hub.recovery.complete(state, self.command)
            self.groups.clear()
            hub.recovery.complete(state, lambda *argv, **kw: b'' if argv[0] == 'systemctl' else self.command(*argv, **kw))
            self.assertFalse(ledger_path.exists())
            self.assertFalse(hub.recovery.STATE.exists())
            self.assertEqual(sum(call[0] == 'groupdel' for call in self.calls), 1)

    def test_tunnel_group_recovery_rejects_noncanonical_names_and_ids(self):
        for name, gid in (('root', 64200), ('sovagrid-tunnel', 0), ('sovagrid-tunnel', 65000)):
            with self.subTest(name=name, gid=gid), self.assertRaises(hub.recovery.RecoveryError):
                hub.recovery.parse_tunnel_group({'name': name, 'gid': gid, 'pending': False, 'removed': False})


class ProcessProofTest(unittest.TestCase):
    def test_checks_all_four_uid_slots_and_handles_exited_process(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for pid, row in ((10, 'Uid:\t0\t10001\t0\t0\n'), (11, 'Uid:\t0\t0\t0\t0\n')):
                (root / str(pid)).mkdir()
                (root / str(pid) / 'status').write_text(row)
            (root / '12').mkdir()
            with patch.object(accounts, 'PROC', root):
                self.assertEqual(accounts.processes(10001), [10])
                (root / '11' / 'status').write_text('Uid:\tunknown\n')
                with self.assertRaisesRegex(accounts.AccountError, 'Uid процесса'):
                    accounts.processes(10001)

    def test_primary_saved_and_supplementary_group_processes_are_detected(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / '10').mkdir()
            (root / '10' / 'status').write_text('Gid:\t0\t0\t0\t0\nGroups:\t0 10005\n')
            with patch.object(accounts, 'PROC', root):
                self.assertEqual(accounts.group_processes(10005), [10])
                self.assertEqual(accounts.group_processes(10004), [])


if __name__ == '__main__':
    unittest.main()
