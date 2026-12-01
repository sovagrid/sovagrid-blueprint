# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Admission uses actual work locks, never the lifetime of an auth token."""

import copy
import fcntl
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "deploy/runtime_admission.py"
spec = importlib.util.spec_from_file_location("runtime_admission_fixture", SOURCE)
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class PreparationTests(unittest.TestCase):
    def test_prepare_preserves_held_inode_and_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "admission"
            uid, gid = os.getuid(), os.getgid()
            runtime.prepare(target, uid=uid, gid=gid)
            with target.open("rb") as holder:
                fcntl.flock(holder, fcntl.LOCK_SH | fcntl.LOCK_NB)
                before = target.stat()
                runtime.prepare(target, uid=uid, gid=gid)
                after = target.stat()
                self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
                with target.open("rb") as updater:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(updater, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(target.read_bytes(), b"")
            self.assertEqual(target.stat().st_mode & 0o777, 0o444)

    def test_prepare_refuses_symlink_hardlink_and_changed_mode(self):
        for kind in ("symlink", "hardlink", "mode", "fifo"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "admission"
                other = Path(directory) / "other"
                other.write_bytes(b"preserve")
                other.chmod(0o444)
                if kind == "symlink":
                    target.symlink_to(other)
                elif kind == "hardlink":
                    os.link(other, target)
                elif kind == "fifo":
                    os.mkfifo(target)
                else:
                    target.write_bytes(b"preserve")
                    target.chmod(0o644)
                before = target.lstat()
                with self.assertRaises((ValueError, OSError)):
                    runtime.prepare(target, uid=os.getuid(), gid=os.getgid())
                self.assertEqual(target.lstat().st_ino, before.st_ino)
                self.assertEqual(other.read_bytes(), b"preserve")


@unittest.skipUnless(os.geteuid() == 0, "host-root contract is exercised on Linux")
class RuntimeFenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.target = Path(temporary.name) / "admission"
        runtime.prepare(self.target)
        self.images = {"hub": "sha256:hub", "ssh-gateway": "sha256:gateway", "web": "sha256:web"}
        self.containers = {
            service: {"Id": "container-" + service, "Image": image,
                      "State": {"Running": True, "Pid": 200 + index},
                      "Config": {"Env": [runtime.ENVIRONMENT]},
                      "Mounts": [{"Type": "bind", "Source": str(self.target),
                                  "Destination": runtime.MOUNT, "RW": False}]}
            for index, (service, image) in enumerate(self.images.items()) if service != "web"
        }
        self.labels = {runtime.LABEL: runtime.PROTOCOL}
        self.calls = []

        def inspect(kind, identifier):
            self.calls.append((kind, identifier))
            if kind == "image":
                return {"Config": {"Labels": self.labels}}
            return copy.deepcopy(next(item for name, item in self.containers.items()
                                      if identifier in ("sovagrid-" + name + "-1", item["Id"])))

        self.addCleanup(mock.patch.stopall)
        mock.patch.object(runtime, "inspect", side_effect=inspect).start()
        self.health = mock.patch.object(runtime, "health").start()
        self.container_lock = mock.patch.object(runtime, "container_lock", side_effect=lambda _pid: self.target.stat()).start()

    def test_true_work_defers_then_release_allows_update_and_blocks_new_work(self):
        with self.target.open("rb") as terminal:
            fcntl.flock(terminal, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                with runtime.exclusive(self.target, self.images):
                    self.fail("an actual terminal lease was ignored")
        with runtime.exclusive(self.target, self.images) as fence:
            fence.assert_held()
            with self.target.open("rb") as new_request:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(new_request, fcntl.LOCK_SH | fcntl.LOCK_NB)
        with self.target.open("rb") as request:
            fcntl.flock(request, fcntl.LOCK_SH | fcntl.LOCK_NB)

    def test_legacy_images_require_session_fallback(self):
        self.labels.clear()
        with runtime.exclusive(self.target, self.images) as fence:
            self.assertIsNone(fence)
        self.health.assert_not_called()

    def test_declared_runtime_with_wrong_mount_env_or_process_is_refused(self):
        original = copy.deepcopy(self.containers["hub"])
        for defect in ("rw", "source", "env", "duplicate_env", "pid", "image"):
            with self.subTest(defect=defect):
                item = copy.deepcopy(original)
                self.containers["hub"] = item
                if defect == "rw":
                    item["Mounts"][0]["RW"] = True
                elif defect == "source":
                    item["Mounts"][0]["Source"] += "-different"
                elif defect == "env":
                    item["Config"]["Env"] = []
                elif defect == "duplicate_env":
                    item["Config"]["Env"].append(runtime.ENVIRONMENT)
                elif defect == "pid":
                    item["State"]["Pid"] = 0
                else:
                    item["Image"] = "sha256:unreviewed"
                with self.assertRaises(ValueError):
                    with runtime.exclusive(self.target, self.images):
                        self.fail("runtime proof was accepted")

    def test_replaced_inode_is_refused_and_exception_releases_lock(self):
        with self.assertRaisesRegex(ValueError, "CHANGED"):
            with runtime.exclusive(self.target, self.images) as fence:
                self.target.rename(self.target.with_suffix(".old"))
                runtime.prepare(self.target)
                fence.assert_held()
        with self.target.open("rb") as request:
            fcntl.flock(request, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_restarted_container_between_proof_and_reservation_is_refused(self):
        def changed(_service, _identifier):
            self.containers["hub"]["State"]["Pid"] += 1
        self.health.side_effect = changed
        with self.assertRaisesRegex(ValueError, "PROCESS_CHANGED"):
            with runtime.exclusive(self.target, self.images):
                self.fail("a restarted runtime was accepted")

    def test_old_bind_inode_cannot_prove_new_host_lock_idle(self):
        previous = self.target.stat()
        self.target.rename(self.target.with_suffix(".old"))
        runtime.prepare(self.target)
        self.container_lock.side_effect = lambda _pid: previous
        with self.assertRaisesRegex(ValueError, "MOUNT_CHANGED"):
            with runtime.exclusive(self.target, self.images):
                self.fail("a stale bind mount was accepted")


if __name__ == "__main__":
    unittest.main()
