#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Reviewed local removal of an enrolled Agent. Run over a verified root SSH route."""
from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types
import uuid
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal, cast, overload

if TYPE_CHECKING:
    from deploy.agent_features import FeatureError, FeatureManager
    from deploy.remote_agent import Enrollment
    from deploy.remote_agent_types import BundleManifest, DataDirectory, FeatureState, ShellAccount
    from deploy.uninstall_types import (AgentReference, InstalledEnrollment, RemovalReply,
                                       RemovalRequest, RemovalState)


JOURNAL = "/var/lib/sovagrid-agent-enrollment"
FEATURES = JOURNAL + "/features.json"
FEATURE_DATA = {"/var/lib/sovagrid-agent/files": "workspace", "/var/lib/sovagrid-shell": "terminal-home"}
FEATURE_UNITS = ("sovagrid-terminal-control.socket", "sovagrid-terminal-control.service")
STATE = JOURNAL + "/state.json"
INSTALLER = "/opt/sovagrid-agent-installer"
HELPER = INSTALLER + "/remote_agent.py"
MANIFEST = INSTALLER + "/source-manifest.json"
SOURCE_ENTRY = "sovagrid-blueprint/deploy/remote_agent.py"
OWNER_ACCOUNTS = {"sovagrid", "sovagrid-tunnel"}
UNITS = ("sovagrid-agent.service", "sovagrid-agent-tunnel.service")
UNIT_PATHS = {unit: "/etc/systemd/system/" + unit for unit in UNITS}
CORE_FILES = {*UNIT_PATHS.values(), "/etc/systemd/system/sovagrid-agent.service.d/10-tunnel.conf",
              "/etc/sovagrid/agent.json", "/etc/sovagrid/agent.token", "/etc/sovagrid/hub-ca.pem",
              "/etc/sovagrid-agent-tunnel/id_ed25519", "/etc/sovagrid-agent-tunnel/id_ed25519.pub",
              "/etc/sovagrid-agent-tunnel-public/known_hosts", MANIFEST}
CORE_DIRECTORIES = {INSTALLER, "/opt/sovagrid-agent", "/etc/sovagrid", "/etc/sovagrid-agent-tunnel",
                    "/etc/sovagrid-agent-tunnel-public", "/var/lib/sovagrid-agent",
                    "/var/empty/sovagrid-tunnel", "/etc/systemd/system/sovagrid-agent.service.d"}
UNSUPPORTED = ("/opt/sovagrid-src", "/opt/sovagrid-agent-local",
               "/etc/sovagrid-hub", "/etc/sovagrid-local", "/var/lib/sovagrid-promotion",
               "/var/lib/sovagrid-hub-tunnels", "/var/lib/.sovagrid-host-restore-in-progress",
               "/etc/systemd/system/sovagrid-agent-local.service")
SHA = re.compile(r"[0-9a-f]{64}\Z")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
REQUEST_FIELDS = {"enrollment_id", "server_id", "ssh_key_fingerprint"}
MAX_REQUEST = 1024
MAX_STATE = 4 * 1024**2
MAX_FEATURES = 128 * 1024


class Refused(Exception):
    pass


def require(value: object, code: str = 'INVALID_REQUEST') -> None:
    if not value:
        raise Refused(code)


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def read_json(raw: str | bytes | bytearray) -> dict[str, Any]:
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(value, dict))
    return cast(dict[str, Any], value)


def encode(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def validate_request(action: str, value: object) -> None:
    require(action in ("preview", "apply"))
    fields = REQUEST_FIELDS | ({"expected_revision"} if action == "apply" else set())
    require(isinstance(value, dict) and set(value) == fields)
    value = cast(dict[str, Any], value)
    for key in ("enrollment_id", "server_id"):
        require(isinstance(value[key], str) and str(uuid.UUID(value[key])) == value[key])
    require(isinstance(value["ssh_key_fingerprint"], str) and FINGERPRINT.fullmatch(value["ssh_key_fingerprint"]))
    if action == "apply":
        require(isinstance(value["expected_revision"], str) and SHA.fullmatch(value["expected_revision"]))


def ssh_program() -> bytes:
    """Carry the trusted sibling module over the existing single stdin stream."""
    uninstall = Path(__file__)
    features = uninstall.with_name("agent_features.py").read_bytes()
    return (b"exec(compile(" + repr(uninstall.read_bytes()).encode() + b", '<agent-uninstall>', 'exec'), "
            b"{'__name__': '__main__', '_FEATURES_SOURCE': " + repr(features).encode() + b"})\n")


class FeatureRemoval:
    """Clean up the separately owned pieces of an enrolled Agent's opt-ins."""

    def __init__(self, removal: AgentRemoval, enrollment: Enrollment, state: RemovalState, feature_bytes: bytes) -> None:
        self.removal = removal
        self.enrollment = enrollment
        self.core = state
        self.raw = feature_bytes
        self.state = cast("FeatureState", read_json(feature_bytes))
        require(type(self.state.get("protocol")) is int and self.state["protocol"] in (1, 2)
                and self.state.get("kind") == "target-features" and self.state.get("phase") == "ready"
                and self.state.get("pending_features") is None and self.state.get("pending_writes") == {}
                and self.state.get("identity") == {**state["identity"], "agent_token_sha256": state["agent_token_sha256"]},
                "FEATURES_NOT_READY")
        directories = self.state.get("data_directories")
        files = self.state.get("owned_files")
        require(isinstance(directories, dict) and set(directories) <= set(FEATURE_DATA)
                and isinstance(files, dict) and set(files) <= {self.unit_path(unit) for unit in FEATURE_UNITS}
                and all(isinstance(item, str) and SHA.fullmatch(item) for item in files.values()), "STATE_CONFLICT")
        self.directories = cast("dict[str, DataDirectory]", directories)
        self.files = cast(dict[str, str], files)
        self.retained = JOURNAL + "/retained-" + state["identity"]["enrollment_id"]
        source = globals().get("_FEATURES_SOURCE")
        if source is None:
            source = Path(__file__).with_name("agent_features.py").read_bytes()
        namespace: dict[str, object] = {"__name__": "sovagrid_removal_feature_helper"}
        exec(compile(source, "<agent-features>", "exec"), namespace)
        self.publish_directory = cast(Callable[[Path, Path], None], namespace["publish_directory"])
        self.feature_error = cast("type[FeatureError]", namespace["FeatureError"])
        self.shell_name = cast(str, namespace["SHELL_NAME"])
        manifest = read_json(removal.read(MANIFEST, mode=0o644, limit=512 * 1024))
        self.manager = cast("type[FeatureManager]", namespace["FeatureManager"])(enrollment, state["source_manifest_sha256"], cast("BundleManifest", manifest), INSTALLER)
        self.manager.core = state
        self.manager.state = self.state
        self.manager.terminal_only = self.state["protocol"] == 2

    @staticmethod
    def unit_path(unit: str) -> str:
        return "/etc/systemd/system/" + unit

    @contextlib.contextmanager
    def checked(self) -> Iterator[None]:
        try:
            yield
        except self.feature_error as error:
            raise Refused(error.code) from None

    def preview(self) -> None:
        with self.checked():
            self.manager.load()
            require(self.manager.state == self.state and self.manager.core == self.core, "STATE_CONFLICT")
            self.manager.socket_snapshot()
            self.verify_units(complete=True)
            require(self.removal.inspect(self.retained, directory=True, mode=0o700, missing=True) is None,
                    "OWNERSHIP_CONFLICT")
            require(all(record["ready"] for record in self.directories.values()), "FEATURES_NOT_READY")

    def active(self, unit: str) -> bool:
        code, _ = self.enrollment.commands.run(["/usr/bin/systemctl", "is-active", "--quiet", unit], check=False)
        require(code in (0, 3, 4), "SERVICE_FAILED")
        return code == 0

    def verify_units(self, *, complete: bool) -> list[str]:
        present = []
        for unit in FEATURE_UNITS:
            path = self.unit_path(unit)
            raw = self.removal.read(path, mode=0o644, limit=32768, missing=True)
            if raw is None:
                require(not complete or path not in self.files, "OWNERSHIP_CONFLICT")
                require(not self.active(unit), "OWNERSHIP_CONFLICT")
                if complete:
                    require(self.manager.unit_policy(unit, optional=True)["LoadState"] == "not-found", "OWNERSHIP_CONFLICT")
                continue
            require(digest(raw) == self.files.get(path) and self.removal.inspect(path).st_gid == os.getegid(),
                    "OWNERSHIP_CONFLICT")
            self.manager.unit_policy(unit)
            present.append(unit)
        return present

    def stop(self) -> None:
        with self.checked():
            self.manager.account_snapshot()
            for unit in self.verify_units(complete=True):
                self.enrollment.commands.run(["/usr/bin/systemctl", "disable", "--now", unit])

    def data_locations(self) -> list[tuple[Path, Path]]:
        """Validate both sides before moving anything, including lost rename replies."""
        parent = self.removal.inspect(self.retained, directory=True, mode=0o700, missing=True)
        allowed = {FEATURE_DATA[name] for name in self.directories}
        if parent is not None:
            require({item.name for item in self.removal.path(self.retained).iterdir()} <= allowed, "UNOWNED_DATA")
        moves = []
        for name, record in self.directories.items():
            destination = self.removal.path(self.retained + "/" + FEATURE_DATA[name])
            source = self.removal.path(name)
            matches = []
            for item in (source, destination):
                try:
                    info = item.lstat()
                except FileNotFoundError:
                    continue
                publication = record["publication"]
                require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == record["mode"] == 0o700
                        and (info.st_dev, info.st_ino, info.st_uid, info.st_gid) ==
                        (publication["dev"], publication["ino"], record["uid"], record["gid"]), "OWNERSHIP_CONFLICT")
                matches.append(item)
            require(len(matches) == 1, "OWNERSHIP_CONFLICT")
            if matches[0] == source:
                staging = self.removal.path(record["publication"]["staging"])
                require(not os.path.lexists(staging), "OWNERSHIP_CONFLICT")
                moves.append((source, destination))
        return moves

    def preserve_data(self, moves: Sequence[tuple[Path, Path]]) -> None:
        if not moves:
            return
        parent = self.removal.path(self.retained)
        parent.mkdir(mode=0o700, exist_ok=True)
        self.removal.inspect(self.retained, directory=True, mode=0o700)
        for source, destination in moves:
            self.publish_directory(source, destination)
            for directory in (source.parent, destination.parent, destination.parent.parent):
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        require(not self.data_locations(), "CLEANUP_REQUIRED")

    def remove_shell(self, snapshot: Mapping[str, object] | None) -> None:
        if snapshot is None:
            return
        require(not self.enrollment.process_snapshot(cast("ShellAccount", self.state["shell_account"])["uid"]), "CLEANUP_REQUIRED")
        if snapshot["user"] is not None:
            self.enrollment.commands.run(["/usr/sbin/userdel", self.shell_name], capture=False)
        current = cast(Mapping[str, object], self.manager.account_snapshot(allow_removed=True))
        require(current["user"] is None, "CLEANUP_REQUIRED")
        if current["group"] is not None:
            self.enrollment.commands.run(["/usr/sbin/groupdel", self.shell_name], capture=False)
        current = cast(Mapping[str, object], self.manager.account_snapshot(allow_removed=True))
        require(current["user"] is None and current["group"] is None, "CLEANUP_REQUIRED")

    def remove(self) -> None:
        with self.checked():
            units = self.verify_units(complete=False)
            require(not any(self.active(unit) for unit in FEATURE_UNITS), "CLEANUP_REQUIRED")
            require(not os.path.lexists(self.removal.path("/run/sovagrid-terminal/control.sock")), "CLEANUP_REQUIRED")
            account = self.manager.account_snapshot(allow_removed=True)
            moves = self.data_locations()
            self.preserve_data(moves)
            self.remove_shell(account)
            for unit in units:
                self.removal.path(self.unit_path(unit)).unlink()
            self.enrollment.commands.run(["/usr/bin/systemctl", "daemon-reload"])


class AgentRemoval:
    def __init__(self, root: Path = Path("/"), *, owner: int = 0) -> None:
        self.root = root
        self.owner = owner

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    @overload
    def inspect(self, absolute: str, *, directory: bool = False, mode: int | None = None,
                missing: Literal[False] = False) -> os.stat_result: ...

    @overload
    def inspect(self, absolute: str, *, directory: bool = False, mode: int | None = None,
                missing: bool) -> os.stat_result | None: ...

    def inspect(self, absolute: str, *, directory: bool = False, mode: int | None = None,
                missing: bool = False) -> os.stat_result | None:
        relative = Path(absolute)
        require(relative.is_absolute() and ".." not in relative.parts, "OWNERSHIP_CONFLICT")
        path = self.root
        try:
            for part in relative.parts[1:]:
                path /= part
                info = path.lstat()
                require(info.st_uid == self.owner and not info.st_mode & 0o022
                        and not stat.S_ISLNK(info.st_mode), "OWNERSHIP_CONFLICT")
        except FileNotFoundError:
            require(missing, "STATE_CONFLICT")
            return None
        require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "OWNERSHIP_CONFLICT")
        require(mode is None or stat.S_IMODE(info.st_mode) == mode, "OWNERSHIP_CONFLICT")
        return info

    @overload
    def read(self, path: str, *, mode: int, limit: int, missing: Literal[False] = False) -> bytes: ...

    @overload
    def read(self, path: str, *, mode: int, limit: int, missing: bool) -> bytes | None: ...

    def read(self, path: str, *, mode: int, limit: int, missing: bool = False) -> bytes | None:
        info = self.inspect(path, mode=mode, missing=missing)
        if info is None:
            return None
        require(info.st_size <= limit, "STATE_CONFLICT")
        fd = os.open(self.path(path), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            current = os.fstat(stream.fileno())
            require((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino), "OWNERSHIP_CONFLICT")
            raw = stream.read(limit + 1)
            require(len(raw) <= limit, "STATE_CONFLICT")
            return raw

    @contextlib.contextmanager
    def lock(self, action: str) -> Iterator[None]:
        self.inspect(JOURNAL, directory=True, mode=0o700)
        path = JOURNAL + "/lock"
        expected = self.inspect(path, mode=0o600)
        shared = action == "preview"
        fd = os.open(self.path(path), (os.O_RDONLY if shared else os.O_RDWR) | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            require((info.st_dev, info.st_ino) == (expected.st_dev, expected.st_ino), "OWNERSHIP_CONFLICT")
            try:
                fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused("BUSY") from None
            yield
        finally:
            os.close(fd)

    def load_helper(self, state: RemovalState) -> InstalledEnrollment:
        manifest_raw = self.read(MANIFEST, mode=0o644, limit=512 * 1024)
        require(digest(manifest_raw) == state.get("source_manifest_sha256"), "SOURCE_CHANGED")
        manifest = read_json(manifest_raw)
        helper_raw = self.read(HELPER, mode=0o644, limit=1024 * 1024)
        expected = manifest.get("sha256", {}).get(SOURCE_ENTRY)
        require(digest(helper_raw) == expected == state["source_files"].get(HELPER), "SOURCE_CHANGED")
        helper = types.ModuleType("sovagrid_verified_installed_enrollment")
        helper.__file__ = str(self.path(HELPER))
        exec(compile(helper_raw, helper.__file__, "exec"), helper.__dict__)
        return cast('InstalledEnrollment', helper)

    def assert_supported(self) -> None:
        for path in UNSUPPORTED:
            item = self.path(path)
            require(not item.exists() and not item.is_symlink(), "UNSUPPORTED_INSTALLATION")

    def known_resources(self, enrollment: Enrollment, state: RemovalState, *, complete: bool, feature_directories: Collection[str] = ()) -> None:
        source_files = state["source_files"]
        allowed_files = set(source_files) | CORE_FILES
        allowed_dirs = set(CORE_DIRECTORIES)
        for path in source_files:
            require(path == HELPER or path.startswith("/opt/sovagrid-agent/"), "OWNERSHIP_CONFLICT")
            allowed_dirs.update(str(parent) for parent in Path(path).parents
                                if str(parent).startswith("/opt/sovagrid-agent/"))
        files = set(state["owned_files"])
        directories = set(state["owned_directories"])
        accounts = set(state["accounts"])
        require(not state["pending_writes"] and files <= allowed_files and directories <= allowed_dirs
                and accounts <= OWNER_ACCOUNTS, "OWNERSHIP_CONFLICT")
        if complete:
            require(files == allowed_files and CORE_DIRECTORIES <= directories
                    and accounts == OWNER_ACCOUNTS, "OWNERSHIP_CONFLICT")
        enrollment.check_owned_files(state)
        for path, mode in state["owned_directories"].items():
            info = enrollment.files.inspect(path, directory=True, missing=not complete)
            if info is not None:
                require(stat.S_IMODE(info.st_mode) == mode, "OWNERSHIP_CONFLICT")
                children = {path + "/" + child.name for child in self.path(path).iterdir()}
                require(children <= files | directories | set(feature_directories), "UNOWNED_DATA")
        for name, account in state["accounts"].items():
            for key in ("uid", "gid"):
                identifier = account.get(key)
                require(type(identifier) is int and identifier > 0, "OWNERSHIP_CONFLICT")
            entry = enrollment.reconcile_account("target", state, name)
            require(entry is not None or not complete, "OWNERSHIP_CONFLICT")

    def expected_revision(self, enrollment: Enrollment, state: RemovalState) -> tuple[str, str | None]:
        request_id = state["identity"]["request_id"]
        require(enrollment.target_state(request_id, required=True) == state, "STATE_CONFLICT")
        enrollment.verify_installed_files(state)
        enrollment.verify_credentials(state)
        raw = self.read(FEATURES, mode=0o600, limit=MAX_FEATURES, missing=True)
        reviewed: dict[str, object] = {"kind": "sovagrid-agent-removal-v1", "identity": state["identity"],
                    "pin": state["ssh_key_fingerprint"], "cas": enrollment.cas("target")}
        feature_directories: Collection[str] = ()
        if raw is not None:
            features = FeatureRemoval(self, enrollment, state, raw)
            features.preview()
            feature_directories = features.directories
            reviewed["features"] = digest(raw)
        else:
            self.require_no_feature_data()
        self.known_resources(enrollment, state, complete=True, feature_directories=feature_directories)
        for unit in UNITS:
            enrollment.check_loaded_unit(unit, state)
        return digest(encode(reviewed)), cast(str | None, reviewed.get("features"))

    def require_no_feature_data(self) -> None:
        # Without the feature ownership ledger, no runtime piece can be adopted.
        paths = (*FEATURE_DATA, *(FeatureRemoval.unit_path(unit) for unit in FEATURE_UNITS))
        require(not any(os.path.lexists(self.path(path)) for path in paths), "UNOWNED_DATA")

    def remove_runtime(self, enrollment: Enrollment, state: RemovalState) -> None:
        operation = state["uninstallation"]
        feature_pin = operation.get("features")
        raw = self.read(FEATURES, mode=0o600, limit=MAX_FEATURES, missing=True)
        if raw is not None:
            require(feature_pin == digest(raw), "OWNERSHIP_CONFLICT")
        if operation["step"] in ("stop", "features"):
            require((raw is None) == (feature_pin is None), "STATE_CONFLICT")
            features = FeatureRemoval(self, enrollment, state, raw) if raw is not None else None
            self.known_resources(enrollment, state, complete=False,
                                 feature_directories=features.directories if features else ())
            if operation["step"] == "stop":
                if features is not None:
                    # A loss of the stop response leaves owned files and accounts intact.
                    features.data_locations()
                    features.stop()
                else:
                    self.require_no_feature_data()
                for unit in UNITS:
                    enrollment.check_loaded_unit(unit, state)
                    enrollment.commands.run(["/usr/bin/systemctl", "disable", "--now", unit])
                operation["step"] = "features" if features is not None else "runtime"
                enrollment.save_state("target", state)
            require(not any(enrollment.services().values()), "CLEANUP_REQUIRED")
            if operation["step"] == "features":
                require(features is not None, "STATE_CONFLICT")
                cast(FeatureRemoval, features).remove()
                operation["step"] = "runtime"
                enrollment.save_state("target", state)
        require(not any(enrollment.services().values()), "CLEANUP_REQUIRED")
        self.require_no_feature_data()
        if raw is not None:
            require(self.read(FEATURES, mode=0o600, limit=MAX_FEATURES) == raw, "OWNERSHIP_CONFLICT")
            self.path(FEATURES).unlink()
        self.known_resources(enrollment, state, complete=False)
        for name, account in list(state["accounts"].items()):
            require(not enrollment.process_snapshot(account["uid"]), "CLEANUP_REQUIRED")
            enrollment.remove_account("target", state, name)
        for path in sorted(set(state["owned_files"]) - {HELPER, MANIFEST}, key=lambda path: (-len(path), path)):
            enrollment.unlink_owned("target", state, path)
        for path in sorted(set(state["owned_directories"]) - {INSTALLER}, key=lambda path: (-len(path), path)):
            if enrollment.files.inspect(path, directory=True, missing=True) is not None:
                self.path(path).rmdir()
            state["owned_directories"].pop(path)
            enrollment.save_state("target", state)
        enrollment.commands.run(["/usr/bin/systemctl", "daemon-reload"])
        operation["step"] = "installer"
        enrollment.save_state("target", state)

    def finish(self, state: RemovalState) -> None:
        require(set(state["owned_files"]) == {HELPER, MANIFEST}
                and set(state["owned_directories"]) == {INSTALLER} and not state["accounts"]
                and not state["pending_writes"], "STATE_CONFLICT")
        if self.inspect(INSTALLER, directory=True, mode=state["owned_directories"][INSTALLER],
                        missing=True) is not None:
            require({path.name for path in self.path(INSTALLER).iterdir()}
                    <= {Path(HELPER).name, Path(MANIFEST).name}, "UNOWNED_DATA")
        owned = []
        for path in (HELPER, MANIFEST):
            raw = self.read(path, mode=0o644, limit=1024 * 1024, missing=True)
            if raw is not None:
                info = self.inspect(path, mode=0o644)
                require(digest(raw) == state["owned_files"][path]
                        and state["file_metadata"][path] == {"mode": 0o644, "gid": info.st_gid},
                        "OWNERSHIP_CONFLICT")
                owned.append(path)
        for path in owned:
            self.path(path).unlink()
        with contextlib.suppress(FileNotFoundError):
            self.path(INSTALLER).rmdir()
        state["uninstallation"]["step"] = "removed"
        state.update({"removed": True, "source_files": {}, "owned_files": {}, "file_metadata": {},
                      "owned_directories": {}, "pending_writes": {}, "accounts": {},
                      "agent_token_sha256": None, "ssh_public_key": None,
                      "ssh_key_fingerprint": None, "phase": "prepared", "local_port": None,
                      "transport": None})
        journal = self.path(JOURNAL)
        fd, temporary = tempfile.mkstemp(prefix=".removal-", dir=journal)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encode(state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path(STATE))
            directory = os.open(journal, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)

    def run(self, action: str, request: object) -> RemovalReply:
        validate_request(action, request)
        request = cast("RemovalRequest", request)
        with self.lock(action):
            state = cast("RemovalState", read_json(self.read(STATE, mode=0o600, limit=MAX_STATE)))
            require(state.get("kind") == "target" and type(state.get("protocol")) is int
                    and state["protocol"] == 1, "STATE_CONFLICT")
            identity: AgentReference = {"enrollment_id": request["enrollment_id"], "server_id": request["server_id"]}
            require(all(state["identity"].get(key) == value for key, value in identity.items()), "WRONG_AGENT")
            operation = state.get("uninstallation")
            if operation is not None:
                require(operation["fingerprint"] == request["ssh_key_fingerprint"]
                        and SHA.fullmatch(operation["revision"])
                        and operation["step"] in ("stop", "features", "runtime", "installer", "removed"), "WRONG_AGENT")
                revision = operation["revision"]
                if operation["step"] == "removed":
                    require(state.get("removed") is True, "STATE_CONFLICT")
                    if action == "apply":
                        require(hmac.compare_digest(revision, request["expected_revision"]), "STALE_PREVIEW")
                    return {**identity, "state": "removed", "revision": revision}
                require(state["phase"] == "uninstalling" and not state.get("removed"), "STATE_CONFLICT")
            else:
                require(state["phase"] == "active" and not state.get("removed")
                        and not state.get("cleanup_started"), "NOT_ACTIVE")
                require(state.get("ssh_key_fingerprint") == request["ssh_key_fingerprint"], "WRONG_AGENT")
            self.assert_supported()
            if operation is None or operation["step"] in ("stop", "features", "runtime"):
                helper = self.load_helper(state)
                enrollment = helper.Enrollment(root=self.root, owner=self.owner, executable=HELPER)
                try:
                    if operation is None:
                        revision, feature_pin = self.expected_revision(enrollment, state)
                    if action == "apply":
                        require(hmac.compare_digest(revision, request["expected_revision"]), "STALE_PREVIEW")
                        if operation is None:
                            state["phase"] = "uninstalling"
                            state["uninstallation"] = {"step": "stop", "revision": revision,
                                                       "fingerprint": request["ssh_key_fingerprint"]}
                            if feature_pin is not None:
                                state["uninstallation"]["features"] = feature_pin
                            enrollment.save_state("target", state)
                        self.remove_runtime(enrollment, state)
                except helper.Refuse as error:
                    raise Refused(error.code) from None
            if action == "preview":
                return {**identity, "state": "ready", "revision": revision}
            require(hmac.compare_digest(revision, request["expected_revision"]), "STALE_PREVIEW")
            self.finish(state)
            return {**identity, "state": "removed", "revision": revision}


def main() -> int:
    os.umask(0o077)
    result: RemovalReply | dict[str, str]
    try:
        require(os.geteuid() == 0, "ROOT_REQUIRED")
        require(2 <= len(sys.argv) <= 3)
        if len(sys.argv) == 3:
            token = sys.argv[2]
            require(1 <= len(token) <= MAX_REQUEST and re.fullmatch(r"[A-Za-z0-9_-]+", token))
            raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        else:
            require(sys.argv[0] != "-")
            raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        require(0 < len(raw) <= MAX_REQUEST)
        result = AgentRemoval().run(sys.argv[1], read_json(raw))
    except Refused as error:
        result = {"error": str(error)}
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeError):
        result = {"error": "INVALID_REQUEST"}
    except OSError:
        result = {"error": "CLEANUP_REQUIRED"}
    print(encode(result).decode("ascii"), flush=True)
    return int("error" in result)


if __name__ == "__main__":
    sys.exit(main())
