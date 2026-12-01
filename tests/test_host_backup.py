# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Offline host archive boundaries, refusal, and private publication."""

from __future__ import annotations

from contextlib import nullcontext
import fcntl
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
import tarfile
from unittest.mock import patch


FILE = Path(__file__).resolve().parents[1] / "deploy" / "host_backup.py"
SPEC = importlib.util.spec_from_file_location("host_backup_under_test", FILE)
assert SPEC and SPEC.loader
backup = importlib.util.module_from_spec(SPEC)
import sys
sys.modules[SPEC.name] = backup
SPEC.loader.exec_module(backup)


class HostBackupTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "run").mkdir()
        self.uid, self.gid = os.geteuid(), os.getegid()
        for name, value in (("ROOT", self.root), ("ROOT_UID", self.uid),
                            ("ROOT_GID", self.gid), ("HUB_UID", self.uid),
                            ("HUB_GID", self.gid),
                            ("WEB_UID", self.uid), ("WEB_GID", self.gid)):
            patcher = patch.object(backup, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.hub = self.root / "var/lib/sovagrid/hub"
        self.hub.mkdir(parents=True, mode=0o700)
        self.hub.chmod(0o700)
        self.database = self.hub / "hub.sqlite"
        self.database.write_bytes(b"offline sqlite placeholder")
        self.database.chmod(0o600)
        self.caddy = self.root / "var/lib/sovagrid/caddy"
        self.caddy.mkdir(mode=0o700)
        self.caddy.chmod(0o700)
        authority = self.caddy / "caddy/pki/authorities/local"
        authority.mkdir(parents=True)
        for name in ("root.crt", "root.key"):
            target = authority / name
            target.write_bytes(b"private fixture")
            target.chmod(0o600)
        self.config = self.root / "etc/sovagrid"
        self.config.mkdir(parents=True)
        self.password = self.config / "admin-password"
        self.password.write_bytes(b"never display this value")
        self.password.chmod(0o600)
        for name in ("agent.json", "agent.token", "hub-ca.pem"):
            target = self.config / name
            target.write_bytes(b"fixture")
            target.chmod(0o644 if name == "hub-ca.pem" else 0o640)
        (self.root / "opt/sovagrid-agent").mkdir(parents=True)
        self.sources = (
            backup.Source("/var/lib/sovagrid/hub", self.uid, "dir", True,
                          True, 0o700, self.gid),
            backup.Source("/var/lib/sovagrid/caddy", self.uid, "dir", True,
                          True, 0o700, self.gid),
            backup.Source("/etc/sovagrid/admin-password", self.uid, "file", True,
                          True, 0o600, self.gid),
            backup.Source("/etc/sovagrid/agent.json", self.uid, private=True,
                          exact_mode=0o640),
            backup.Source("/etc/sovagrid/agent.token", self.uid, private=True,
                          exact_mode=0o640),
            backup.Source("/etc/sovagrid/hub-ca.pem", self.uid),
            backup.Source("/opt/sovagrid-agent", self.uid, "dir"),
        )

    def archive(self) -> dict:
        with patch.object(backup, "_locks", return_value=nullcontext()), \
             patch.object(backup, "_require_offline"), \
             patch.object(backup, "_layout", return_value="full"), \
             patch.object(backup, "_source_manifest", return_value=None), \
             patch.object(backup, "_sources", return_value=self.sources), \
             patch.object(backup.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=self.gid)):
            return backup.create()["archive"]

    def web_agent_fixture(self) -> None:
        root = self.root / backup.WEB_AGENT_DIR.lstrip("/")
        root.mkdir(mode=0o700)
        root.chmod(0o700)
        jobs = root / "jobs"
        jobs.mkdir(mode=0o700)
        jobs.chmod(0o700)
        for path, contents in ((root / ".bundle.lock", b""),
                               (jobs / ".lock", b"\0"),
                               (jobs / ".enrollment-web-mutation", b""),
                               (jobs / ("a" * 32 + ".json"), b"{\"phase\":\"prepared\"}\n")):
            path.write_bytes(contents)
            path.chmod(0o600)
        raw = b"a pinned installer bundle\n"
        bundle = root / ("source-" + hashlib.sha256(raw).hexdigest() + ".tar.gz")
        bundle.write_bytes(raw)
        bundle.chmod(0o600)
        audit = root / "completed-enrollments.jsonl"
        audit.write_bytes(b'{"event":"complete"}\n')
        audit.chmod(0o600)
        marker = self.root / backup.WEB_AGENT_MARKER.lstrip("/")
        marker.write_bytes(backup.WEB_AGENT_MARKER_CONTENT)
        marker.chmod(0o600)
        units = []
        for path in backup.WEB_AGENT_UNIT_PATHS:
            target = self.root / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("[Unit]\nDescription=fixture\n")
            target.chmod(0o644)
            units.append(backup.Source(path, self.uid, exact_mode=0o644, gid=self.gid))
        self.sources += (
            backup.Source(backup.WEB_AGENT_MARKER, self.uid, private=True,
                          exact_mode=0o600, gid=self.gid),
            backup.Source(backup.WEB_AGENT_DIR, self.uid, "dir", private=True,
                          exact_mode=0o700, gid=self.gid),
            *units,
        )
        self.web_agent_root = root
        self.web_agent_bundle = bundle

    def test_direct_hub_backup_refuses_collector_lock_contention(self) -> None:
        lock = self.root / "run/sovagrid-promotion.lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(backup, "_layout", return_value="hub-only"), \
                 self.assertRaisesRegex(backup.Refused, "BUSY"):
                with backup._promotion_lock():
                    self.fail("collector lock was ignored")
        finally:
            os.close(fd)

    def test_private_archive_round_trip_without_public_paths(self) -> None:
        self.assertEqual(backup.list_archives()["archives"], [])
        result = self.archive()
        self.assertEqual(result["layout"], "full")
        self.assertGreaterEqual(result["files"], 10)
        self.assertEqual(set(result), {"id", "created_at", "layout", "bytes", "files"})
        self.assertNotIn("password", str(result))
        output = self.root / "var/lib/sovagrid-host-backups"
        self.assertEqual(output.stat().st_mode & 0o777, 0o700)
        for suffix in (".tar.gz", ".manifest.json"):
            self.assertEqual((output / (result["id"] + suffix)).stat().st_mode & 0o777,
                             0o600)
        self.assertEqual(backup.verify(result["id"])["verified"], True)
        self.assertEqual(backup.list_archives()["archives"], [result])

    def test_runtime_admission_lock_is_optional_and_preserves_readonly_metadata(self) -> None:
        name = "/var/lib/sovagrid/.runtime-admission.lock"
        definition = next(item for item in backup.CORE if item.path == name)
        self.assertFalse(definition.required)
        self.assertEqual((definition.owner, definition.gid, definition.exact_mode), (0, 0, 0o444))
        target = self.root / name.lstrip("/")
        target.write_bytes(b"")
        target.chmod(0o444)
        self.sources += (backup.Source(name, self.uid, exact_mode=0o444, gid=self.gid),)
        result = self.archive()
        self.assertTrue(backup.verify(result["id"])["verified"])
        with tarfile.open(self.root / "var/lib/sovagrid-host-backups" / (result["id"] + ".tar.gz")) as archive:
            item = archive.getmember(name.lstrip("/"))
            self.assertEqual((item.mode, item.uid, item.gid), (0o444, self.uid, self.gid))

    def test_vpn_routing_lock_is_archived_only_with_exact_private_metadata(self) -> None:
        directory = self.root / "etc/sovagrid-vpn-routing"
        directory.mkdir(parents=True, mode=0o700)
        directory.chmod(0o700)
        lock = directory / "lock"
        lock.write_bytes(b"")
        lock.chmod(0o600)
        self.sources += (backup.Source("/etc/sovagrid-vpn-routing", self.uid,
                                       "dir", private=True, exact_mode=0o700,
                                       gid=self.gid),)
        result = self.archive()
        archive = self.root / "var/lib/sovagrid-host-backups" / (result["id"] + ".tar.gz")
        with tarfile.open(archive, "r:gz") as stream:
            member = stream.getmember("etc/sovagrid-vpn-routing/lock")
            self.assertEqual((member.uid, member.gid, member.mode, member.size),
                             (self.uid, self.gid, 0o600, 0))

        for uid, gid, mode in ((self.uid + 1, self.gid, 0o600),
                               (self.uid, self.gid + 1, 0o600),
                               (self.uid, self.gid, 0o640)):
            with self.subTest(uid=uid, gid=gid, mode=mode):
                info = SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid,
                                       st_gid=gid, st_nlink=1, st_size=0)
                with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
                    backup._check(info, backup.Source("/etc/sovagrid-vpn-routing/lock"),
                                  directory=False)
        lock.write_bytes(b"unexpected")
        with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
            backup._scan(self.sources, deadline=time.monotonic() + 5)
        lock.write_bytes(b"")
        foreign = directory / "foreign"
        foreign.write_bytes(b"")
        foreign.chmod(0o600)
        with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
            backup._scan(self.sources, deadline=time.monotonic() + 5)

    def test_web_agent_bundle_journal_and_units_are_in_private_archive(self) -> None:
        self.web_agent_fixture()
        result = self.archive()
        archive = self.root / "var/lib/sovagrid-host-backups" / (result["id"] + ".tar.gz")
        with tarfile.open(archive, "r:gz") as stream:
            names = set(stream.getnames())
        self.assertIn(backup.WEB_AGENT_MARKER.lstrip("/"), names)
        self.assertIn(backup.WEB_AGENT_DIR.lstrip("/") + "/jobs/" + "a" * 32 + ".json",
                      names)
        self.assertIn(str(self.web_agent_bundle.relative_to(self.root)), names)
        self.assertIn(backup.WEB_AGENT_AUDIT.lstrip("/"), names)
        for path in backup.WEB_AGENT_UNIT_PATHS:
            self.assertIn(path.lstrip("/"), names)
        self.assertTrue(backup.verify(result["id"])["verified"])

    def test_web_agent_canonical_and_legacy_uuid_jobs_survive_backup(self) -> None:
        self.web_agent_fixture()
        name = "01234567-89ab-4cde-8fab-0123456789ab.json"
        job = self.web_agent_root / "jobs" / name
        job.write_bytes(b'{"phase":"complete"}\n')
        job.chmod(0o600)
        result = self.archive()
        archive = self.root / "var/lib/sovagrid-host-backups" / (result["id"] + ".tar.gz")
        with tarfile.open(archive, "r:gz") as stream:
            names = set(stream.getnames())
        prefix = backup.WEB_AGENT_JOBS.lstrip("/") + "/"
        self.assertIn(prefix + name, names)
        self.assertIn(prefix + "a" * 32 + ".json", names)
        self.assertTrue(backup.verify(result["id"])["verified"])

    def test_web_restore_metadata_survives_backup_but_bulk_cache_is_excluded(self) -> None:
        self.web_agent_fixture()
        prefix = self.web_agent_root / "restores"
        prefix.mkdir(mode=0o700)
        expected = []
        for kind in ("imports", "operations"):
            collection = prefix / kind
            collection.mkdir(mode=0o700)
            operation = collection / ("f" * 32)
            operation.mkdir(mode=0o700)
            for name, raw in ((".lock", b""), ("state.json", b'{"phase":"review"}\n'),
                              ("." + "e" * 32 + ".tmp", b"")):
                path = operation / name
                path.write_bytes(raw)
                path.chmod(0o600)
                expected.append(str(path.relative_to(self.root)))
        cache = self.root / "var/cache/sovagrid-web-restores/imports"
        cache.mkdir(parents=True)
        (cache / "never-archive-payload.bin").write_bytes(b"bulk transfer bytes")
        result = self.archive()
        archive = self.root / "var/lib/sovagrid-host-backups" / (result["id"] + ".tar.gz")
        with tarfile.open(archive, "r:gz") as stream:
            names = set(stream.getnames())
        self.assertTrue(set(expected) <= names)
        self.assertFalse(any(name.startswith("var/cache/") for name in names))
        self.assertTrue(backup.verify(result["id"])["verified"])

    def test_web_restore_metadata_has_closed_names_private_modes_and_size_bound(self) -> None:
        base = backup.WEB_RESTORE_STATE
        for path in (base + "/payloads", base + "/imports/not-an-id", base + "/operations/" + "a" * 32 + "/key.pem",
                     base + "/operations/" + "a" * 32 + "/state.json/extra",
                     base + "/imports/../state.json"):
            with self.subTest(path=path), self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
                backup._web_agent_source(path)
        self.web_agent_fixture()
        directory = self.web_agent_root / "restores/operations" / ("f" * 32)
        directory.mkdir(parents=True, mode=0o700)
        for path in (directory.parent.parent, directory.parent, directory):
            path.chmod(0o700)
        state = directory / "state.json"
        state.write_bytes(b"{}\n")
        state.chmod(0o644)
        with patch.object(backup.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=self.gid)):
            with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
                backup._scan(self.sources, deadline=time.monotonic() + 5)
            state.chmod(0o600)
            state.write_bytes(b"x" * (backup.WEB_RESTORE_MAX_STATE + 1))
            with self.assertRaisesRegex(backup.Refused, "SIZE_LIMIT"):
                backup._scan(self.sources, deadline=time.monotonic() + 5)

    def test_web_agent_noncanonical_uuid_and_path_forms_are_rejected(self) -> None:
        self.web_agent_fixture()
        for name in ("01234567-89AB-4cde-8fab-0123456789ab.json",
                     "01234567-89ab-4cde-8fab0123456789ab.json",
                     "01234567--89ab-4cde-8fab-0123456789ab.json",
                     "01234567-89ab-4cde-8fab-0123456789ab.json.bak",
                     "a" * 32 + ".json\n"):
            with self.subTest(name=name):
                job = self.web_agent_root / "jobs" / name
                job.write_bytes(b"{}\n")
                job.chmod(0o600)
                with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
                    backup._scan(self.sources, deadline=time.monotonic() + 5)
                job.unlink()
        for name in ("../" + "a" * 32 + ".json", "sub/" + "a" * 32 + ".json",
                     "a" * 32 + ".json/extra"):
            with self.subTest(path=name), self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
                backup._web_agent_source(backup.WEB_AGENT_JOBS + "/" + name)

    def test_web_agent_inventory_refuses_foreign_or_damaged_state(self) -> None:
        self.web_agent_fixture()
        foreign = self.web_agent_root / "ssh-password.txt"
        foreign.write_bytes(b"unexpected credential")
        foreign.chmod(0o600)
        with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
            self.archive()
        foreign.unlink()
        self.web_agent_bundle.write_bytes(b"wrong package")
        with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
            self.archive()
        self.web_agent_bundle.unlink()
        self.web_agent_root.joinpath("jobs", "a" * 32 + ".json").chmod(0o644)
        with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
            self.archive()
        self.assertFalse((self.root / "var/lib/sovagrid-host-backups").exists())

    def test_web_agent_interrupted_temps_are_skipped_only_when_private(self) -> None:
        self.web_agent_fixture()
        temporary = self.web_agent_root / ".source-Abc123"
        temporary.write_bytes(b"abandoned")
        temporary.chmod(0o600)
        job_temporary = self.web_agent_root / "jobs/.enrollment-Abc123"
        job_temporary.write_bytes(b"partial")
        job_temporary.chmod(0o600)
        with patch.object(backup.grp, "getgrnam", return_value=SimpleNamespace(
                gr_gid=self.gid)):
            entries, _ = backup._scan(self.sources, deadline=time.monotonic() + 5)
        self.assertNotIn(str(temporary.relative_to(self.root)),
                         {item.path.lstrip("/") for item in entries})
        self.assertNotIn(str(job_temporary.relative_to(self.root)),
                         {item.path.lstrip("/") for item in entries})
        temporary.chmod(0o644)
        with patch.object(backup.grp, "getgrnam", return_value=SimpleNamespace(
                gr_gid=self.gid)):
            with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
                backup._scan(self.sources, deadline=time.monotonic() + 5)

    def test_web_agent_marker_requires_complete_state_and_active_unit(self) -> None:
        self.web_agent_fixture()
        with patch.object(backup.grp, "getgrnam", return_value=SimpleNamespace(
                gr_gid=self.gid)):
            present = {item.path for item in backup._scan(
                self.sources, deadline=time.monotonic() + 5)[0]}
        self.assertEqual(backup._web_agent_required(present),
                         {backup.WEB_AGENT_MARKER, backup.WEB_AGENT_DIR,
                          backup.WEB_AGENT_JOBS, *backup.WEB_AGENT_UNIT_PATHS})
        with self.assertRaisesRegex(backup.Refused, "MISSING_SOURCE"):
            backup._web_agent_required(present - {backup.WEB_AGENT_JOBS})
        with self.assertRaisesRegex(backup.Refused, "UNMANAGED_WEB_AGENT"):
            backup._web_agent_required(present - {backup.WEB_AGENT_MARKER})

        def run(args):
            return ("sovagrid-web-agent-control.socket loaded active listening\n"
                    "sovagrid-web-agent-control.service loaded active running\n"
                    if args[0] == "systemctl" else "")

        with patch.object(backup, "_layout", return_value="full"), \
             patch.object(backup, "_run", side_effect=run):
            self.assertEqual(backup.plan()["active_units"],
                             sorted(backup.WEB_AGENT_UNITS))
            marker = self.root / backup.WEB_AGENT_MARKER.lstrip("/")
            marker.write_bytes(b"bad marker\n")
            with self.assertRaisesRegex(backup.Refused, "UNSAFE_WEB_AGENT_MARKER"):
                backup.plan()
            marker.unlink()
            with self.assertRaisesRegex(backup.Refused, "UNMANAGED_WEB_AGENT"):
                backup.plan()

    def test_hub_only_archive_does_not_adopt_external_agent(self) -> None:
        local_sources = self.sources[:3]
        with patch.object(backup, "_locks", return_value=nullcontext()), \
             patch.object(backup, "_require_offline"), \
             patch.object(backup, "_layout", return_value="hub-only"), \
             patch.object(backup, "_source_manifest", return_value=None), \
             patch.object(backup, "_sources", return_value=local_sources):
            result = backup.create()["archive"]
        self.assertEqual(result["layout"], "hub-only")
        archive = (self.root / "var/lib/sovagrid-host-backups" /
                   (result["id"] + ".tar.gz"))
        with tarfile.open(archive, "r:gz") as stream:
            names = set(stream.getnames())
        self.assertFalse(any(name.startswith("etc/sovagrid/agent") for name in names))
        self.assertIn("etc/sovagrid/admin-password", names)
        self.assertTrue(backup.verify(result["id"])["verified"])

    def test_list_is_newest_first(self) -> None:
        first = self.archive()
        time.sleep(0.002)
        second = self.archive()
        self.assertEqual([item["id"] for item in backup.list_archives()["archives"]],
                         [second["id"], first["id"]])

    def test_prepinned_archive_id_is_used_once_for_journaled_operation(self) -> None:
        identity = "f" * 32
        with patch.object(backup, "_require_offline"), patch.object(
                backup, "_layout", return_value="full"), patch.object(
                backup, "_source_manifest", return_value=None), patch.object(
                backup, "_sources", return_value=self.sources), patch.object(
                backup.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=self.gid)):
            result = backup._create_locked(identity=identity)["archive"]
            self.assertEqual(result["id"], identity)
            with self.assertRaisesRegex(backup.Refused, "ID_CONFLICT"):
                backup._create_locked(identity=identity)
            with self.assertRaisesRegex(backup.Refused, "INVALID_ID"):
                backup._create_locked(identity="../unsafe")
        self.assertTrue(backup.verify(identity)["verified"])

    def test_symlink_and_hardlink_sources_refused_before_writing(self) -> None:
        alias = self.hub / "unexpected"
        alias.symlink_to(self.password)
        with self.assertRaises(backup.Refused):
            self.archive()
        alias.unlink()
        os.link(self.password, alias)
        with self.assertRaises(backup.Refused):
            self.archive()
        self.assertFalse((self.root / "var/lib/sovagrid-host-backups").exists())

    def test_private_bootstrap_password_mode_enforced(self) -> None:
        self.password.chmod(0o644)
        with self.assertRaisesRegex(backup.Refused, "UNSAFE_SOURCE"):
            self.archive()

    def test_publish_failure_removes_orphan_archive(self) -> None:
        real_replace = os.replace

        def fail_manifest(source, target):
            if str(target).endswith(".manifest.json"):
                raise OSError("simulated write failure")
            return real_replace(source, target)

        with patch.object(backup.os, "replace", side_effect=fail_manifest):
            with self.assertRaises(OSError):
                self.archive()
        self.assertEqual(list((self.root / "var/lib/sovagrid-host-backups").iterdir()), [])

    def test_missing_verify_and_invalid_id_are_bounded(self) -> None:
        with self.assertRaisesRegex(backup.Refused, "NOT_FOUND"):
            backup.verify("a" * 32)
        with self.assertRaisesRegex(backup.Refused, "INVALID_ID"):
            backup.verify("../../etc/shadow")

    def test_corrupt_archive_and_orphan_are_detected(self) -> None:
        result = self.archive()
        output = self.root / "var/lib/sovagrid-host-backups"
        archive = output / (result["id"] + ".tar.gz")
        with archive.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaisesRegex(backup.Refused, "ARCHIVE_CHANGED"):
            backup.verify(result["id"])
        archive.unlink()
        with self.assertRaisesRegex(backup.Refused, "INCOMPLETE_ARCHIVE"):
            backup.list_archives()

    def test_full_and_hub_only_sources_do_not_adopt_external_home_agent(self) -> None:
        full = {item.path for item in backup.CORE + backup.FULL}
        local = {item.path for item in backup.CORE + backup.HUB_ONLY}
        self.assertIn("/etc/sovagrid/agent.token", full)
        self.assertIn("/etc/sovagrid-local", local)
        self.assertNotIn("/etc/sovagrid/agent.token", local)
        self.assertNotIn("/etc/sovagrid/hub-ca.pem", local)
        self.assertNotIn("/var/lib/sovagrid-agent/files", full)
        self.assertNotIn("/var/lib/sovagrid-agent-local/files", local)
        self.assertNotIn("/var/lib/sovagrid-vpn", local)
        self.assertNotIn("/etc/sovagrid-vpn", local)
        self.assertNotIn("/root/.ssh", full | local)
        self.assertNotIn("sovagrid-agent.service", backup.WRITERS["hub-only"])
        self.assertNotIn("sovagrid-agent-tunnel.service", backup.WRITERS["hub-only"])
        self.assertNotIn("sovagrid-vpn-routing.service", backup.WRITERS["full"])

    def test_plan_preserves_transport_and_blocks_only_managed_writer(self) -> None:
        unit = self.root / "etc/systemd/system/sovagrid-vpn-status.timer"
        unit.parent.mkdir(parents=True)
        unit.write_text("[Timer]\n")
        unit.chmod(0o644)

        def run(args):
            if args[0] == "systemctl":
                return ("sovagrid-agent-tunnel.service loaded active running external\n"
                        "sovagrid-agent.service loaded active running external\n"
                        "sovagrid-vpn-routing.service loaded active exited route\n"
                        "sovagrid-vpn-status.timer loaded active waiting writer\n")
            return ""

        with patch.object(backup, "_layout", return_value="hub-only"), \
             patch.object(backup, "_run", side_effect=run):
            planned = backup.plan()
            self.assertEqual(planned["active_units"], ["sovagrid-vpn-status.timer"])
            self.assertFalse(planned["offline_ready"])
            with self.assertRaisesRegex(backup.Refused, "SERVICES_RUNNING"):
                backup._require_offline("hub-only")

    def test_hub_only_refuses_temporary_external_recovery_dependency(self) -> None:
        dependency = self.root / "etc/systemd/system/sovagrid-agent.service.requires"
        dependency.mkdir(parents=True)
        (dependency / "sovagrid-external-agent-recovery.service").symlink_to(
            "../sovagrid-external-agent-recovery.service")
        with patch.object(backup, "_layout", return_value="hub-only"):
            with self.assertRaisesRegex(backup.Refused, "EXTERNAL_AGENT_UPDATE_BUSY"):
                backup.plan()

    def test_optional_gateway_is_managed_without_accepting_foreign_containers(self) -> None:
        identities = {"hub": "a" * 12, "web": "b" * 12,
                      "ssh-gateway": "c" * 12}

        def run(args):
            if args[0] == "systemctl":
                return ""
            service = next((item.rsplit("=", 1)[1] for item in args
                            if item.startswith("label=com.docker.compose.service=")), None)
            if service is not None:
                return identities.get(service, "")
            return "\n".join(identities.values())

        with patch.object(backup, "_layout", return_value="hub-only"), patch.object(
                backup, "_run", side_effect=run):
            del identities["ssh-gateway"]
            self.assertEqual(backup.plan()["running_containers"], ["hub", "web"])
            identities["ssh-gateway"] = "c" * 12
            with self.assertRaisesRegex(backup.Refused, "UNMANAGED_GATEWAY"):
                backup.plan()
            marker = backup._host(backup.SSH_GATEWAY_MARKER)
            marker.write_bytes(backup.SSH_GATEWAY_MARKER_CONTENT)
            marker.chmod(0o600)
            self.assertEqual(backup.plan()["running_containers"],
                             ["hub", "web", "ssh-gateway"])
            marker.write_bytes(b"wrong marker content\n")
            with self.assertRaisesRegex(backup.Refused, "UNSAFE_GATEWAY_MARKER"):
                backup.plan()
            marker.write_bytes(backup.SSH_GATEWAY_MARKER_CONTENT)
            marker.chmod(0o644)
            with self.assertRaisesRegex(backup.Refused, "UNSAFE_GATEWAY_MARKER"):
                backup.plan()
            marker.chmod(0o600)
            marker.unlink()
            marker.symlink_to(self.password)
            with self.assertRaisesRegex(backup.Refused, "UNSAFE_GATEWAY_MARKER"):
                backup.plan()
            marker.unlink()
            marker.write_bytes(backup.SSH_GATEWAY_MARKER_CONTENT)
            marker.chmod(0o600)
            identities["foreign"] = "d" * 12
            with self.assertRaisesRegex(backup.Refused, "CONTAINER_AMBIGUOUS"):
                backup.plan()
            del identities["foreign"]
            identities["ssh-gateway"] = "c" * 12 + "\n" + "d" * 12
            with self.assertRaisesRegex(backup.Refused, "CONTAINER_AMBIGUOUS"):
                backup.plan()

    def test_source_digest_is_bounded_and_requires_installed_generation(self) -> None:
        with patch.object(backup, "_require_root"), patch.object(
                backup, "_source_manifest", return_value="b" * 64):
            self.assertEqual(backup.source()["manifest_sha256"], "b" * 64)
        with patch.object(backup, "_require_root"), patch.object(
                backup, "_source_manifest", return_value=None):
            with self.assertRaisesRegex(backup.Refused, "SOURCE_UNAVAILABLE"):
                backup.source()

    def test_unknown_active_unit_is_not_silently_ignored(self) -> None:
        def run(args):
            return ("sovagrid-new-writer.service loaded active running unknown\n"
                    if args[0] == "systemctl" else "")
        with patch.object(backup, "_layout", return_value="hub-only"), \
             patch.object(backup, "_run", side_effect=run):
            with self.assertRaisesRegex(backup.Refused, "UNKNOWN_ACTIVE_UNIT"):
                backup.plan()

    def test_size_limit_rejects_unbounded_source(self) -> None:
        with patch.object(backup, "MAX_FILE_BYTES", 3):
            with self.assertRaisesRegex(backup.Refused, "SIZE_LIMIT"):
                backup._scan(self.sources, deadline=time.monotonic() + 2)


if __name__ == "__main__":
    unittest.main()
