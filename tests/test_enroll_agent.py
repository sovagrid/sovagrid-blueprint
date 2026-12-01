# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Interrupted local enrollment must reuse its original issued identity."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "deploy/enroll_agent.py"
spec = importlib.util.spec_from_file_location("enroll_agent_fixture", SOURCE)
enroll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(enroll)


class EnrollmentRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.config = self.directory / "agent.json"
        self.token = self.directory / "agent.token"
        self.receipt = self.directory / ".agent-enrollment-pending.json"
        self.ca = self.directory / "hub-ca.pem"
        self.password = self.directory / "admin-password"
        self.argv = [str(SOURCE), "--name", "fixture-host", "--config", str(self.config),
                     "--token", str(self.token), "--ca", str(self.ca), "--gid", str(os.getgid())]
        self.output = io.StringIO()
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(sys, "argv", self.argv).start()
        self.contexts = mock.patch.object(enroll.ssl, "create_default_context").start()
        mock.patch.object(enroll, "input", return_value="admin", create=True).start()
        self.password_prompt = mock.patch.object(enroll.getpass, "getpass", return_value="admin-secret").start()
        self.requests = mock.patch.object(enroll, "request", side_effect=self.request).start()
        if os.geteuid() != 0:
            # Keep real publication/fsync/read paths on macOS, simulating only the
            # root ownership unavailable to an unprivileged local test process.
            real_fstat = os.fstat

            def root_fstat(fd):
                values = list(real_fstat(fd))
                values[4] = 0
                if stat.S_IMODE(values[0]) == 0o600:
                    values[5] = 0
                return os.stat_result(values)

            mock.patch.object(enroll.os, "geteuid", return_value=0).start()
            mock.patch.object(enroll.os, "fchown").start()
            mock.patch.object(enroll.os, "fstat", side_effect=root_fstat).start()

    def request(self, path, context, payload=None, token=None, method="POST"):
        if path == "/api/v1/session":
            return {} if method == "DELETE" else {"token": "session-secret"}
        self.assertEqual((path, method, payload),
                         ("/api/v1/servers", "POST", {"name": "fixture-host"}))
        return {"id": "issued-server", "agent_token": "issued-agent-secret"}

    def invoke(self):
        with contextlib.redirect_stdout(self.output), contextlib.redirect_stderr(self.output):
            enroll.main()

    def interrupt_second_write(self):
        write = enroll.write_private

        def interrupted(path, content, gid, **kwargs):
            if path == self.config:
                raise OSError("fixture config publication interrupted")
            return write(path, content, gid, **kwargs)

        with mock.patch.object(enroll, "write_private", side_effect=interrupted):
            with self.assertRaisesRegex(OSError, "publication interrupted"):
                self.invoke()

    def assert_recovery_rejected(self):
        before = {path: path.read_bytes() for path in (self.config, self.token, self.receipt)
                  if path.is_file() and not path.is_symlink()}
        self.requests.reset_mock()
        with self.assertRaises((ValueError, OSError, SystemExit)):
            self.invoke()
        self.requests.assert_not_called()
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content)

    def test_second_write_failure_resumes_same_identity_without_another_request(self):
        self.interrupt_second_write()
        self.assertTrue(self.receipt.is_file(), "issued credentials need a durable recovery receipt")
        self.assertEqual(self.token.read_text(), "issued-agent-secret\n")
        self.assertFalse(self.config.exists())
        self.requests.reset_mock()
        self.contexts.reset_mock()
        self.password_prompt.reset_mock()
        self.invoke()
        self.requests.assert_not_called()
        self.contexts.assert_not_called()
        self.password_prompt.assert_not_called()
        self.assertEqual(json.loads(self.config.read_text())["server_id"], "issued-server")
        self.assertEqual(self.token.read_text(), "issued-agent-secret\n")
        self.assertFalse(self.receipt.exists())
        for secret in ("admin-secret", "session-secret", "issued-agent-secret"):
            self.assertNotIn(secret, self.output.getvalue())

    def test_interruption_after_atomic_publication_can_leave_an_owned_temporary_link(self):
        self.interrupt_second_write()
        receipt_link = self.directory / ".agent-receipt-temporary"
        token_link = self.directory / ".agent-token-temporary"
        os.link(self.receipt, receipt_link)
        os.link(self.token, token_link)
        self.requests.reset_mock()
        self.invoke()
        self.requests.assert_not_called()
        self.assertEqual(self.token.read_text(), "issued-agent-secret\n")
        self.assertEqual(json.loads(self.config.read_text())["server_id"], "issued-server")
        # Recovery never deletes an arbitrary path derived from receipt data.
        self.assertTrue(receipt_link.exists())
        self.assertTrue(token_link.exists())
    def test_receipt_is_durable_and_root_only_before_either_final_file_is_published(self):
        write = enroll.write_private
        sync = enroll.sync_directory
        events = []

        def synced(path):
            sync(path)
            events.append("directory synced")

        def observed(path, content, gid, **kwargs):
            if path in (self.token, self.config):
                self.assertEqual(events[0:2], ["directory synced", "directory synced"])
                self.assertTrue(self.receipt.exists())
                self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)
                receipt = json.loads(self.receipt.read_text())
                self.assertEqual(receipt["agent_token"], "issued-agent-secret")
                self.assertEqual(json.loads(receipt["config"])["server_id"], "issued-server")
            return write(path, content, gid, **kwargs)

        with mock.patch.object(enroll, "write_private", side_effect=observed), \
                mock.patch.object(enroll, "sync_directory", side_effect=synced):
            self.invoke()
        self.assertFalse(self.receipt.exists())
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(self.token.stat().st_mode), 0o640)
        self.assertEqual(events[-2:], ["directory synced", "directory synced"])

    def test_receipt_only_recovers_after_failure_before_first_final_publication(self):
        write = enroll.write_private

        def interrupted(path, content, gid, **kwargs):
            if path == self.token:
                raise OSError("fixture token publication interrupted")
            return write(path, content, gid, **kwargs)

        with mock.patch.object(enroll, "write_private", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.invoke()
        self.assertTrue(self.receipt.exists())
        self.assertFalse(self.config.exists())
        self.assertFalse(self.token.exists())
        self.requests.reset_mock()
        self.invoke()
        self.requests.assert_not_called()
        self.assertEqual(self.token.read_text(), "issued-agent-secret\n")
        self.assertEqual(json.loads(self.config.read_text())["server_id"], "issued-server")

    def test_finished_pair_with_receipt_is_verified_without_rewriting(self):
        unlink = Path.unlink

        def interrupted(path, *args, **kwargs):
            if path == self.receipt:
                raise OSError("fixture receipt removal interrupted")
            return unlink(path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", new=interrupted):
            with self.assertRaises(OSError):
                self.invoke()
        identities = (self.config.stat().st_ino, self.token.stat().st_ino)
        self.requests.reset_mock()
        with mock.patch.object(enroll, "write_private", side_effect=AssertionError("must not rewrite")):
            self.invoke()
        self.requests.assert_not_called()
        self.assertEqual((self.config.stat().st_ino, self.token.stat().st_ino), identities)
        self.assertFalse(self.receipt.exists())

    def test_changed_receipt_data_fails_closed(self):
        self.interrupt_second_write()
        original = self.receipt.read_text()
        for field in ("agent_token", "server_id", "config", "parameters", "sha256", "version"):
            with self.subTest(field=field):
                data = json.loads(original)
                data[field] = "changed receipt data"
                self.receipt.write_text(json.dumps(data))
                self.assert_recovery_rejected()
                self.assertFalse(self.config.exists())
        for invalid in ("{", "[]", original.replace('"version":1', '"version":true')):
            with self.subTest(invalid=invalid[:12]):
                self.receipt.write_text(invalid)
                self.assert_recovery_rejected()

    def test_recomputed_digest_does_not_authorize_another_config_or_write_path(self):
        self.interrupt_second_write()
        data = json.loads(self.receipt.read_text())
        outside = self.directory / "must-not-be-created"
        data["config"] = json.dumps({"server_id": "issued-server", "token_file": str(outside)})
        data.pop("sha256")
        data["sha256"] = enroll.hashlib.sha256(enroll.canonical(data).encode()).hexdigest()
        self.receipt.write_text(json.dumps(data))
        self.assert_recovery_rejected()
        self.assertFalse(outside.exists())

    def test_changed_invocation_parameters_fail_closed(self):
        self.interrupt_second_write()
        for flag, replacement in (("--name", "other-host"), ("--ca", str(self.directory / "other-ca")),
                                  ("--gid", str(os.getgid() + 1)),
                                  ("--config", str(self.directory / "other-config")),
                                  ("--token", str(self.directory / "other-token"))):
            with self.subTest(flag=flag):
                index = self.argv.index(flag) + 1
                original = self.argv[index]
                self.argv[index] = replacement
                self.assert_recovery_rejected()
                self.argv[index] = original
        self.argv.extend(["--password-file", str(self.password)])
        self.assert_recovery_rejected()

    def test_changed_partial_token_fails_closed_before_creating_config(self):
        self.interrupt_second_write()
        self.token.write_text("unknown-token\n")
        self.assert_recovery_rejected()
        self.assertFalse(self.config.exists())

    def test_changed_existing_config_fails_closed_before_creating_token(self):
        self.interrupt_second_write()
        self.token.unlink()
        self.config.write_text('{"server_id":"unknown"}\n')
        self.config.chmod(0o640)
        self.assert_recovery_rejected()
        self.assertFalse(self.token.exists())

    def test_unsafe_receipt_permissions_symlink_or_file_type_fail_closed(self):
        self.interrupt_second_write()
        self.receipt.chmod(0o640)
        self.assert_recovery_rejected()
        original = self.receipt.read_bytes()
        self.receipt.unlink()
        other = self.directory / "other-receipt"
        other.write_bytes(original)
        other.chmod(0o600)
        self.receipt.symlink_to(other)
        self.assert_recovery_rejected()
        self.receipt.unlink()
        os.mkfifo(self.receipt, 0o600)
        self.assert_recovery_rejected()
        self.assertFalse(self.config.exists())

    def test_unsafe_partial_token_is_not_adopted(self):
        self.interrupt_second_write()
        self.token.chmod(0o600)
        self.assert_recovery_rejected()
        self.token.unlink()
        other = self.directory / "other-token"
        other.write_text("issued-agent-secret\n")
        other.chmod(0o640)
        self.token.symlink_to(other)
        self.assert_recovery_rejected()
        self.assertFalse(self.config.exists())

    def test_success_and_unknown_existing_pair_preserve_refusal(self):
        self.invoke()
        self.assert_recovery_rejected()
        self.config.unlink()
        self.assert_recovery_rejected()
        self.token.unlink()
        self.token.symlink_to(self.directory / "missing")
        self.assert_recovery_rejected()

    def test_writer_cannot_clobber_unknown_file_or_dangling_symlink(self):
        self.token.write_text("preserve")
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                if symlink:
                    self.token.unlink()
                    self.token.symlink_to(self.directory / "missing")
                with self.assertRaises(FileExistsError):
                    enroll.write_private(self.token, "must-not-replace", os.getgid())
                if symlink:
                    self.assertTrue(self.token.is_symlink())
                else:
                    self.assertEqual(self.token.read_text(), "preserve")

    def test_no_final_file_is_published_when_receipt_publication_fails(self):
        with mock.patch.object(enroll.os, "link", side_effect=OSError("fixture receipt publication failed")):
            with self.assertRaises(OSError):
                self.invoke()
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.config.exists())
        self.assertFalse(self.token.exists())

    def test_wrong_owner_and_writable_parent_are_rejected(self):
        self.interrupt_second_write()
        original_fstat = os.fstat

        def changed_owner(descriptor):
            values = list(original_fstat(descriptor))
            values[4] = 123456
            return os.stat_result(values)

        with mock.patch.object(enroll.os, "fstat", side_effect=changed_owner):
            with self.assertRaises(ValueError):
                enroll.read_private(self.receipt, 0, 0o600)
        self.directory.chmod(0o770)
        self.assert_recovery_rejected()


if __name__ == "__main__":
    unittest.main()
