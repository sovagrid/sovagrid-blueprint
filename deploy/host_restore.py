#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Inspect, stage and control restoration of SovaGrid host archives.

Staging writes only to a private directory and never installs files or starts
services. Portable apply uses a separately confirmed transaction with writer
fencing, a durable journal, recovery and rollback, when the runner enables it.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ctypes
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import grp
import pwd
import re
import shutil
import subprocess
import stat
import sys
import tarfile
import time
import uuid
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, cast


sys.dont_write_bytecode = True


def _sibling(filename: str, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    if spec is None or spec.loader is None:
        raise RuntimeError("SovaGrid archive validator unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


if TYPE_CHECKING:
    from deploy.portable_restore_api import CoreAPI, ExporterAPI, RestoreAPI
    from deploy.portable_restore_types import ApplyPreview, ApplyStatus, RetryReply, ArchiveInspection, VerifiedArchive, CompatibilityPlan, CleanArchivePlan, DockerTarget, PortableReviewFields, PortableCleanPlan, StageCreated, StageStatus, PortableStageStatus, PortableMetadataHashes, BaseApplyReview, StageMarker
    from deploy.host_image_export import ImageReply, PortableReceipt
    from deploy import host_backup as _host_backup
    backup = _host_backup
else:
    backup = _sibling("host_backup.py", "_sovagrid_host_restore_backup")
PROTOCOL = "sovagrid-host-restore-plan-v1"
STAGE_PROTOCOL = "sovagrid-host-restore-stage-v1"
PORTABLE_STAGE_PROTOCOL = "sovagrid-portable-restore-stage-v1"
PORTABLE_RECEIPT_V1 = "sovagrid-portable-host-receipt-v1"
PORTABLE_RECEIPT_V2 = "sovagrid-portable-host-receipt-v2"
MAX_UNIT_STATES = 32
ENABLEMENT_STATES = frozenset((
    "enabled", "enabled-runtime", "disabled", "static", "indirect", "alias",
    "masked", "masked-runtime", "linked", "linked-runtime", "generated", "transient",
))
STAGING = Path("/var/lib/.sovagrid-host-restore-staging")
RESTORE_PORTS = frozenset((80, 443, 8766, 8767))
MIN_RESTORE_FREE = 512 * 1024**2
MAX_DOCKER_OUTPUT = 128 * 1024
DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
ID = re.compile(r"[0-9a-f]{32}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
GENERATED = re.compile(
    r"sovagrid-[a-z]+/(?:[A-Za-z0-9_.-]+/)*__pycache__/"
    r"[A-Za-z0-9_.-]+\.cpython-[0-9]+\.pyc\Z"
)
COMPONENTS = frozenset(("sovagrid-blueprint", "sovagrid-hub", "sovagrid-web",
                        "sovagrid-agent", "sovagrid-vpn"))
# Check the managed namespaces as well as the exact archived sources. The
# private archive directory is deliberately absent: a clean target can hold a
# copied archive pair there without being mistaken for an installed SovaGrid.
TARGET_NAMESPACES = frozenset((
    "/etc/sovagrid", "/etc/sovagrid-hub", "/etc/sovagrid-local",
    "/etc/sovagrid-vpn", "/etc/sovagrid-vpn-routing",
    "/etc/sovagrid-service", "/etc/sovagrid-service-local",
    "/etc/sovagrid-journal", "/var/lib/sovagrid",
    "/var/lib/sovagrid-vpn", "/var/lib/sovagrid-containers",
    "/var/lib/sovagrid-containers-local",
    "/var/lib/sovagrid-promotion", "/var/lib/sovagrid-agent",
    "/var/lib/sovagrid-agent-local",
    "/var/lib/sovagrid-host-backup-operations",
    "/var/cache/sovagrid-web-restores",
    "/opt/sovagrid-src", "/opt/sovagrid-vpn", "/opt/sovagrid-agent",
    "/opt/sovagrid-agent-local",
))
SCAN_NAMESPACES = (
    "/etc", "/etc/systemd/system", "/opt", "/usr/local/bin",
    "/usr/local/libexec", "/var/lib",
)
REQUIRED_BUNDLE = frozenset((
    "sovagrid-blueprint/run.sh",
    "sovagrid-blueprint/deploy/compose.yaml",
    "sovagrid-hub/Dockerfile",
    "sovagrid-web/Dockerfile",
    "sovagrid-web/deploy/Caddyfile.container",
    "sovagrid-agent/deploy/sovagrid-agent.service",
    "sovagrid-vpn/deploy/sovagrid-vpn-status.service",
))
DIRECT_FILES = {
    "/var/lib/sovagrid/hub": frozenset(
        ("hub.sqlite", "hub.sqlite-wal", "hub.sqlite-shm", "telegram-bot-token")),
    "/etc/sovagrid-hub": frozenset(("bot.token", "hub-only-auto-update.json")),
    "/etc/sovagrid-vpn": frozenset(("amnezia-control.enabled",
                                   "amnezia-wireguard-control.enabled",
                                   "amnezia-install.lock")),
    "/etc/sovagrid-service": frozenset(("enabled", "units.json")),
    "/etc/sovagrid-service-local": frozenset(("enabled", "units.json")),
    "/etc/sovagrid-journal": frozenset(("units.json",)),
    "/etc/sovagrid-local": frozenset(("agent.json", "agent.token", "hub-ca.pem")),
    "/etc/sovagrid-vpn-routing": frozenset(("policy.json", "lock")),
    "/var/lib/sovagrid/vpn": frozenset(("status.json",)),
    "/var/lib/sovagrid-containers": frozenset(("snapshot.json",)),
    "/var/lib/sovagrid-containers-local": frozenset(("snapshot.json",)),
}
# These groups are created by the installer. A clean target has neither group,
# so archive inspection must validate the archived numeric identity instead of
# resolving group names against the target's /etc/group.
DYNAMIC_GROUPS = (
    frozenset(("/etc/sovagrid/agent.json", "/etc/sovagrid/agent.token")),
    frozenset(("/etc/sovagrid-local/agent.json", "/etc/sovagrid-local/agent.token",
               "/etc/sovagrid-local/hub-ca.pem",
               "/var/lib/sovagrid-containers-local",
               "/var/lib/sovagrid-containers-local/snapshot.json")),
)
DYNAMIC_GROUP_PATHS = frozenset().union(*DYNAMIC_GROUPS)
MAX_BUNDLE_MANIFEST = 512 * 1024
MAX_BUNDLE_FILES = backup.MAX_FILES
VPN_STATE_ROOT = "/var/lib/sovagrid-vpn"
VPN_INSTANCE = re.compile(r"[a-z][a-z0-9-]{1,31}\Z")
MAX_VPN_STATE = 256 * 1024
MAX_VPN_CONFIG = 256 * 1024
MAX_VPN_INSTANCES = 64
MAX_VPN_CAPTURE_BYTES = 4 * 1024 * 1024
VPN_LISTEN_PORT = re.compile(r"\s*ListenPort\s*=\s*([0-9]{1,5})\s*\Z")


class Refused(RuntimeError):
    """Stable machine-readable refusal without names of private files."""


def _require_root() -> None:
    if os.geteuid() != 0:
        raise Refused("ROOT_REQUIRED")


def _id(value: object) -> str:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        raise Refused("INVALID_ID")
    return value


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value = {}
    for key, item in pairs:
        if key in value:
            raise Refused("INVALID_BUNDLE")
        value[key] = item
    return value


def _fingerprint(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
            info.st_gid, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def _archive_fd(identity: str) -> tuple[int, backup.ArchiveManifest]:
    manifest = backup._record(identity)
    if manifest["source_manifest_sha256"] is None:
        raise Refused("SOURCE_UNPINNED")
    output = backup._output(create=False)
    target = output / (identity + ".tar.gz")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != backup.ROOT_UID or
                info.st_gid != backup.ROOT_GID or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_nlink != 1 or info.st_size != manifest["bytes"]):
            raise Refused("UNSAFE_ARCHIVE")
        return fd, manifest
    except BaseException:
        os.close(fd)
        raise


def _hash_archive(fd: int, manifest: backup.ArchiveManifest, *, deadline: float) -> tuple[int, ...]:
    before = os.fstat(fd)
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise Refused("TIME_LIMIT")
        block = os.read(fd, 1024 * 1024)
        if not block:
            break
        total += len(block)
        if total > backup.MAX_BYTES:
            raise Refused("SIZE_LIMIT")
        digest.update(block)
    if (total != manifest["bytes"] or digest.hexdigest() != manifest["sha256"] or
            _fingerprint(os.fstat(fd)) != _fingerprint(before)):
        raise Refused("ARCHIVE_CHANGED")
    return _fingerprint(before)


def _member_path(member: tarfile.TarInfo) -> tuple[str, bool]:
    if member.type not in (tarfile.REGTYPE, tarfile.DIRTYPE) or member.linkname:
        raise Refused("INVALID_ARCHIVE")
    name = member.name.rstrip("/")
    if (member.type == tarfile.REGTYPE and name != member.name) or member.name.endswith("//"):
        raise Refused("INVALID_ARCHIVE")
    try:
        raw = name.encode("utf-8")
    except UnicodeError as exc:
        raise Refused("INVALID_ARCHIVE") from exc
    parts = name.split("/")
    if (not name or name.startswith("/") or len(raw) > 4096 or len(parts) > 64 or
            any(part in ("", ".", "..") or len(part.encode("utf-8")) > 255
                for part in parts)):
        raise Refused("INVALID_ARCHIVE")
    if (type(member.uid) is not int or type(member.gid) is not int or
            not 0 <= member.uid <= 65535 or not 0 <= member.gid <= 65535 or
            type(member.mode) is not int or member.mode & ~0o777 or
            type(member.mtime) is not int or not 0 <= member.mtime <= 253402300799 or
            type(member.size) is not int or member.size < 0 or
            member.size > backup.MAX_FILE_BYTES or
            (member.isdir() and member.size != 0)):
        raise Refused("INVALID_ARCHIVE")
    return "/" + name, member.isdir()


def _source_for(path: str, sources: tuple[backup.Source, ...]) -> backup.Source:
    matches = [source for source in sources if path == source.path or
               (source.kind == "dir" and path.startswith(source.path + "/"))]
    if len(matches) != 1:
        raise Refused("UNEXPECTED_PATH")
    return matches[0]


def _check_member(path: str, member: tarfile.TarInfo, directory: bool,
                  sources: tuple[backup.Source, ...], directories: set[str]) -> None:
    source = _source_for(path, sources)
    if path == source.path:
        if (source.kind == "dir") != directory:
            raise Refused("INVALID_ARCHIVE")
        selected = source
    else:
        remainder = path[len(source.path) + 1:]
        parent = path.rsplit("/", 1)[0]
        if parent not in directories:
            raise Refused("INVALID_ARCHIVE")
        child = remainder.split("/", 1)[0]
        if child in source.excluded:
            raise Refused("UNEXPECTED_PATH")
        if source.path == "/opt/sovagrid-src":
            if child not in COMPONENTS | {"sovagrid-bundle.json"}:
                raise Refused("UNEXPECTED_PATH")
            if child == "sovagrid-bundle.json" and "/" in remainder:
                raise Refused("UNEXPECTED_PATH")
        fixed = DIRECT_FILES.get(source.path)
        if fixed is not None and (child not in fixed or "/" in remainder or directory):
            raise Refused("UNEXPECTED_PATH")
        try:
            selected = backup._web_agent_source(path) or backup.Source(path, source.owner)
        except backup.Refused as exc:
            raise Refused("UNEXPECTED_PATH") from exc
        if (path.startswith(backup.WEB_AGENT_DIR + "/") and
                directory != (selected.kind == "dir")):
            raise Refused("INVALID_ARCHIVE")
        limit = backup._web_agent_limit(path)
        if limit is not None and member.size > limit:
            raise Refused("INVALID_ARCHIVE")
        if backup._web_agent_nonempty(path) and member.size == 0:
            raise Refused("INVALID_ARCHIVE")
        if path == "/etc/sovagrid-vpn-routing/lock" and member.size != 0:
            raise Refused("INVALID_ARCHIVE")
    info = SimpleNamespace(st_mode=(stat.S_IFDIR if directory else stat.S_IFREG) |
                          member.mode, st_uid=member.uid, st_gid=member.gid,
                          st_nlink=1, st_size=member.size)
    if path in DYNAMIC_GROUP_PATHS:
        local_snapshot_dir = path == "/var/lib/sovagrid-containers-local"
        if (directory != local_snapshot_dir or member.uid != backup.ROOT_UID or
                member.gid == 0 or member.mode != (0o750 if local_snapshot_dir else 0o640)):
            raise Refused("INVALID_ARCHIVE")
        return
    try:
        backup._check(info, selected, directory=directory)
    except (backup.Refused, KeyError) as exc:
        raise Refused("INVALID_ARCHIVE") from exc


def _bundle(raw: bytes, files: dict[str, str], generated: set[str],
            directories: set[str]) -> None:
    if not 0 < len(raw) <= MAX_BUNDLE_MANIFEST:
        raise Refused("INVALID_BUNDLE")
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
    except (UnicodeError, ValueError) as exc:
        raise Refused("INVALID_BUNDLE") from exc
    if (not isinstance(value, dict) or set(value) != {"format", "components", "sha256"} or
            type(value["format"]) is not int or value["format"] != 1 or
            not isinstance(value["components"], dict) or
            set(value["components"]) != COMPONENTS or
            not isinstance(value["sha256"], dict) or
            not 1 <= len(value["sha256"]) <= MAX_BUNDLE_FILES):
        raise Refused("INVALID_BUNDLE")
    hashes = value["sha256"]
    if not REQUIRED_BUNDLE <= set(hashes) or set(hashes) != set(files):
        raise Refused("INVALID_BUNDLE")
    try:
        invalid_hashes = any(
            not isinstance(name, str) or
            len(name.encode("utf-8")) > 4096 or
            name.split("/", 1)[0] not in COMPONENTS or
            not isinstance(digest, str) or SHA.fullmatch(digest) is None or
            files[name] != digest for name, digest in hashes.items())
    except UnicodeError as exc:
        raise Refused("INVALID_BUNDLE") from exc
    if invalid_hashes:
        raise Refused("INVALID_BUNDLE")
    for component, record in value["components"].items():
        if (not isinstance(record, dict) or set(record) != {"commit", "file_count"} or
                not isinstance(record["commit"], str) or
                COMMIT.fullmatch(record["commit"]) is None or
                type(record["file_count"]) is not int or
                record["file_count"] != sum(name.startswith(component + "/")
                                            for name in hashes)):
            raise Refused("INVALID_BUNDLE")
    if any(GENERATED.fullmatch(name) is None or
           name.split("/", 1)[0] not in COMPONENTS for name in generated):
        raise Refused("INVALID_BUNDLE")
    expected_directories: set[str] = set()
    for name in set(files) | generated | {"sovagrid-bundle.json"}:
        parts = name.split("/")
        expected_directories.update("/".join(parts[:depth])
                                    for depth in range(1, len(parts)))
    if directories != expected_directories:
        raise Refused("INVALID_BUNDLE")


def _required(layout: str, present: set[str]) -> set[str]:
    chosen = backup.CORE + (backup.FULL if layout == "full" else backup.HUB_ONLY)
    required = {source.path for source in chosen if source.required}
    required.update((
        "/var/lib/sovagrid/hub/hub.sqlite",
        "/var/lib/sovagrid/caddy/caddy/pki/authorities/local/root.crt",
        "/var/lib/sovagrid/caddy/caddy/pki/authorities/local/root.key",
        "/opt/sovagrid-src/sovagrid-bundle.json",
    ))
    if layout == "full":
        required.update(("/etc/sovagrid/agent.json", "/etc/sovagrid/agent.token",
                         "/etc/sovagrid/hub-ca.pem", "/opt/sovagrid-agent"))
    elif "/etc/sovagrid-local/agent.json" in present:
        required.update(("/etc/sovagrid-local/agent.token",
                         "/etc/sovagrid-local/hub-ca.pem",
                         "/opt/sovagrid-agent-local"))
        if "/var/lib/sovagrid-promotion/local-container-inventory.json" in present:
            required.update((
                "/var/lib/sovagrid-containers-local",
                "/var/lib/sovagrid-containers-local/snapshot.json",
                "/etc/systemd/system/sovagrid-container-inventory-local.service",
                "/etc/systemd/system/sovagrid-container-inventory-local.timer",
            ))
    try:
        required.update(backup._web_agent_required(present))
    except backup.Refused as exc:
        raise Refused("INVALID_ARCHIVE") from exc
    return required


def _identities(present: set[str], dynamic_gids: dict[str, int]) -> dict[str, dict[str, int]]:
    """Return the identities an installer must reserve before restoring owners.

    Agent group IDs are allocated dynamically. Their archived GIDs must be
    reserved for the matching full or Hub-only identity, rather than silently
    allocating different GIDs and making restored tokens inaccessible.
    """
    users = {"sovagrid-hub": backup.HUB_UID, "sovagrid-web": backup.WEB_UID}
    groups = {"sovagrid-hub": backup.HUB_GID, "sovagrid-web": backup.WEB_GID}
    if backup.WEB_AGENT_MARKER in present:
        groups["sovagrid-web-agent"] = 10005
    if "/etc/sovagrid/.terminal-unit-managed-by-run-sh" in present:
        users["sovagrid-shell"] = groups["sovagrid-shell"] = 10003
    if "/etc/sovagrid/.journal-managed-by-run-sh" in present:
        users["sovagrid-journal"] = groups["sovagrid-journal"] = 10004
    if "/etc/sovagrid/agent.json" in present:
        groups["sovagrid"] = dynamic_gids["/etc/sovagrid/agent.json"]
    elif "/etc/sovagrid-local/agent.json" in present:
        groups["sovagrid-local"] = dynamic_gids["/etc/sovagrid-local/agent.json"]
    return {"users": users, "groups": groups}


def _identity_conflicts(identities: dict[str, dict[str, int]]) -> int:
    """Consult NSS as run.sh does, including identities outside local files."""
    collisions = 0
    try:
        for name, uid in identities["users"].items():
            try:
                named = pwd.getpwnam(name)
            except KeyError:
                named = None
            try:
                numbered = pwd.getpwuid(uid)
            except KeyError:
                numbered = None
            if (named is not None and
                    (named.pw_uid != uid or named.pw_gid != identities["groups"][name])):
                collisions += 1
            if numbered is not None and numbered.pw_name != name:
                collisions += 1
        for name, gid in identities["groups"].items():
            try:
                named_group = grp.getgrnam(name)
            except KeyError:
                named_group = None
            try:
                numbered_group = grp.getgrgid(gid)
            except KeyError:
                numbered_group = None
            if named_group is not None and named_group.gr_gid != gid:
                collisions += 1
            if numbered_group is not None and numbered_group.gr_name != name:
                collisions += 1
        for agent_name in ("sovagrid", "sovagrid-local"):
            if agent_name not in identities["groups"]:
                continue
            try:
                agent = pwd.getpwnam(agent_name)
            except KeyError:
                agent = None
            if agent is not None and (agent.pw_uid == 0 or
                                      agent.pw_gid != identities["groups"][agent_name]):
                collisions += 1
    except (OSError, ValueError) as exc:
        raise Refused("IDENTITY_CHECK_UNAVAILABLE") from exc
    return collisions


def _expected_stage_digest(files: dict[str, tuple[int, bytes]],
                           directories: set[str]) -> str:
    """Hash the private tree that extraction must create, including parents.

    All stage items have root ownership and private modes; the original tar
    metadata remains bound by the archive SHA. Paths and file digests here are
    derived from a fully validated archive, never from a directory listing.
    """
    children: dict[str, list[str]] = {}
    leaves: dict[str, list[str]] = {}
    if len(directories) + len(files) > backup.MAX_FILES * 32:
        raise Refused("FILE_LIMIT")
    for directory in directories:
        parent = directory.rsplit("/", 1)[0] if "/" in directory else ""
        children.setdefault(parent, []).append(directory)
    for file in files:
        parent = file.rsplit("/", 1)[0] if "/" in file else ""
        leaves.setdefault(parent, []).append(file)
    digest = hashlib.sha256()

    pending = [""]
    while pending:
        parent = pending.pop()
        subdirs = sorted(children.get(parent, []))
        for directory in subdirs:
            digest.update(b"D\0" + directory.encode("utf-8") + b"\0")
        for file in sorted(leaves.get(parent, [])):
            size, file_digest = files[file]
            digest.update(b"F\0" + file.encode("utf-8") + b"\0" +
                          str(size).encode("ascii") + b"\0" + file_digest)
        pending.extend(reversed(subdirs))
    return digest.hexdigest()


def _inspect_tar(fd: int, manifest: backup.ArchiveManifest, sources: tuple[backup.Source, ...], *, deadline: float,
                 managed_unit_hashes: dict[str, str] | None = None) -> ArchiveInspection:
    os.lseek(fd, 0, os.SEEK_SET)
    seen: set[str] = set()
    directories: set[str] = set()
    source_hashes: dict[str, str] = {}
    generated: set[str] = set()
    source_directories: set[str] = set()
    bundle_raw = b""
    total = 0
    count = 0
    dynamic_gids: dict[str, int] = {}
    vpn_instances: set[str] = set()
    vpn_contents: dict[str, bytes] = {}
    vpn_capture_bytes = 0
    vpn_unverified = False
    staged_files: dict[str, tuple[int, bytes]] = {}
    staged_dirs: set[str] = set()
    try:
        with os.fdopen(os.dup(fd), "rb") as archive_file:
            with tarfile.open(fileobj=archive_file, mode="r|gz") as archive:
                for member in archive:
                    if time.monotonic() > deadline:
                        raise Refused("TIME_LIMIT")
                    path, directory = _member_path(member)
                    if path in seen or count >= backup.MAX_FILES:
                        raise Refused("INVALID_ARCHIVE")
                    _check_member(path, member, directory, sources, directories)
                    components = path.lstrip("/").split("/")
                    staged_dirs.update("/".join(components[:depth])
                                       for depth in range(1, len(components)))
                    if len(staged_dirs) + len(staged_files) > backup.MAX_FILES * 32:
                        raise Refused("FILE_LIMIT")
                    if path in DYNAMIC_GROUP_PATHS:
                        dynamic_gids[path] = member.gid
                    vpn_parts = (path[len(VPN_STATE_ROOT) + 1:].split("/")
                                 if path.startswith(VPN_STATE_ROOT + "/") else [])
                    if vpn_parts:
                        instance = vpn_parts[0]
                        if instance == ".lock":
                            if len(vpn_parts) != 1 or directory:
                                vpn_unverified = True
                        elif instance == "amnezia-provision":
                            # Its external container/config is outside this archive.
                            vpn_unverified = True
                        elif VPN_INSTANCE.fullmatch(instance) is None:
                            vpn_unverified = True
                        elif instance not in vpn_instances:
                            if len(vpn_instances) >= MAX_VPN_INSTANCES:
                                vpn_unverified = True
                            else:
                                vpn_instances.add(instance)
                        if (len(vpn_parts) > 2 and
                                vpn_parts[-1] in ("state.json", "server.conf")):
                            vpn_unverified = True
                        if vpn_unverified:
                            vpn_contents.clear()
                            vpn_capture_bytes = 0
                    seen.add(path)
                    count += 1
                    if directory:
                        directories.add(path)
                        staged_dirs.add(path.lstrip("/"))
                        if path.startswith("/opt/sovagrid-src/"):
                            source_directories.add(path[len("/opt/sovagrid-src/"):])
                        continue
                    total += member.size
                    if total > backup.MAX_BYTES:
                        raise Refused("SIZE_LIMIT")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise Refused("INVALID_ARCHIVE")
                    digest = hashlib.sha256()
                    remaining = member.size
                    bundle_path = "/opt/sovagrid-src/sovagrid-bundle.json"
                    marker_path = backup.SSH_GATEWAY_MARKER
                    web_marker_path = backup.WEB_AGENT_MARKER
                    vpn_capture = (len(vpn_parts) == 2 and
                                   vpn_parts[0] in vpn_instances and
                                   vpn_parts[1] in ("state.json", "server.conf"))
                    vpn_limit = (MAX_VPN_STATE if vpn_parts and
                                 vpn_parts[-1] == "state.json" else MAX_VPN_CONFIG)
                    if vpn_capture and (member.size > vpn_limit or
                                        vpn_capture_bytes + member.size >
                                        MAX_VPN_CAPTURE_BYTES):
                        vpn_unverified = True
                        vpn_contents.clear()
                        vpn_capture_bytes = 0
                    capture = (bytearray() if path in
                               (bundle_path, marker_path, web_marker_path) or
                               (vpn_capture and not vpn_unverified) else None)
                    if path == bundle_path and member.size > MAX_BUNDLE_MANIFEST:
                        raise Refused("INVALID_BUNDLE")
                    if path == marker_path and member.size != len(
                            backup.SSH_GATEWAY_MARKER_CONTENT):
                        raise Refused("INVALID_ARCHIVE")
                    if path == web_marker_path and member.size != len(
                            backup.WEB_AGENT_MARKER_CONTENT):
                        raise Refused("INVALID_ARCHIVE")
                    while remaining:
                        if time.monotonic() > deadline:
                            raise Refused("TIME_LIMIT")
                        block = stream.read(min(1024 * 1024, remaining))
                        if not block:
                            raise Refused("INVALID_ARCHIVE")
                        digest.update(block)
                        if capture is not None:
                            capture.extend(block)
                        remaining -= len(block)
                    staged_files[path.lstrip("/")] = (member.size, digest.digest())
                    if (managed_unit_hashes is not None and
                            path.startswith("/etc/systemd/system/sovagrid-")):
                        managed_unit_hashes[path.rsplit("/", 1)[1]] = digest.hexdigest()
                    if capture is not None:
                        if vpn_capture:
                            vpn_contents[path] = bytes(capture)
                            vpn_capture_bytes += member.size
                        elif path == marker_path:
                            if bytes(capture) != backup.SSH_GATEWAY_MARKER_CONTENT:
                                raise Refused("INVALID_ARCHIVE")
                        elif path == web_marker_path:
                            if bytes(capture) != backup.WEB_AGENT_MARKER_CONTENT:
                                raise Refused("INVALID_ARCHIVE")
                        else:
                            bundle_raw = bytes(capture)
                    elif path.startswith(backup.WEB_AGENT_DIR + "/"):
                        bundle = backup.WEB_AGENT_BUNDLE.fullmatch(path.rsplit("/", 1)[1])
                        if bundle is not None and digest.hexdigest() != bundle.group(1):
                            raise Refused("INVALID_ARCHIVE")
                    elif path.startswith("/opt/sovagrid-src/"):
                        relative = path[len("/opt/sovagrid-src/"):]
                        if GENERATED.fullmatch(relative):
                            generated.add(relative)
                        else:
                            source_hashes[relative] = digest.hexdigest()
    except (tarfile.TarError, EOFError, OSError, ValueError, OverflowError) as exc:
        raise Refused("INVALID_ARCHIVE") from exc
    if count != manifest["files"] or not _required(manifest["layout"], seen) <= seen:
        raise Refused("INVALID_ARCHIVE")
    for group in DYNAMIC_GROUPS:
        if len({dynamic_gids[path] for path in group if path in dynamic_gids}) > 1:
            raise Refused("INVALID_ARCHIVE")
    if not bundle_raw or hashlib.sha256(bundle_raw).hexdigest() != manifest[
            "source_manifest_sha256"]:
        raise Refused("INVALID_BUNDLE")
    _bundle(bundle_raw, source_hashes, generated, source_directories)
    vpn_ports, vpn_ports_verified = _archived_vpn_ports(
        vpn_instances, vpn_contents, unverified=vpn_unverified)
    return {"archive": backup._summary(manifest), "source_manifest_sha256": manifest[
                "source_manifest_sha256"], "uncompressed_bytes": total,
            "entries": count, "generated_bytecode_files": len(generated),
            "materialized_tree_sha256": _expected_stage_digest(staged_files,
                                                                 staged_dirs),
            "identities": _identities(seen, dynamic_gids),
            "vpn_udp_ports": vpn_ports, "vpn_ports_verified": vpn_ports_verified}


def _archived_vpn_ports(instances: set[str], contents: dict[str, bytes],
                        *, unverified: bool) -> tuple[list[int], bool]:
    """Extract public UDP ports without returning archived keys or configuration."""
    if unverified:
        return [], False
    ports: set[int] = set()
    for instance in instances:
        prefix = f"{VPN_STATE_ROOT}/{instance}/"
        state_raw = contents.get(prefix + "state.json")
        config_raw = contents.get(prefix + "server.conf")
        if state_raw is None or config_raw is None:
            return [], False
        try:
            state = json.loads(state_raw, object_pairs_hook=_unique)
            config = config_raw.decode("ascii")
        except (UnicodeError, ValueError, Refused):
            return [], False
        if (not isinstance(state, dict) or type(state.get("schema_version")) is not int or
                state["schema_version"] != 1 or
                state.get("name") != instance or type(state.get("port")) is not int or
                not 1024 <= state["port"] <= 65535):
            return [], False
        if not config.startswith(
                "# SovaGrid managed; edit with sovagrid_vpn.manage only\n[Interface]\n"):
            return [], False
        listen_lines = [line for line in config.splitlines()
                        if line.lstrip().startswith("ListenPort")]
        declared = ([int(match.group(1))] if len(listen_lines) == 1 and
                    (match := VPN_LISTEN_PORT.fullmatch(listen_lines[0])) is not None
                    else [])
        if len(declared) != 1 or declared[0] != state["port"] or state["port"] in ports:
            return [], False
        ports.add(state["port"])
    return sorted(ports), True


def verify(identity: str) -> VerifiedArchive:
    """Validate a private archive and every member without extracting it."""
    _require_root()
    identity = _id(identity)
    deadline = time.monotonic() + 2 * backup.MAX_SECONDS
    fd, manifest = _archive_fd(identity)
    try:
        before = _hash_archive(fd, manifest, deadline=deadline)
        sources = backup._sources(manifest["layout"])
        result = _inspect_tar(fd, manifest, sources, deadline=deadline)
        if _fingerprint(os.fstat(fd)) != before:
            raise Refused("ARCHIVE_CHANGED")
    finally:
        os.close(fd)
    return {"ok": True, "protocol": PROTOCOL, "verified": True, **result}


def plan(identity: str) -> CompatibilityPlan:
    """Show compatibility only; no write path or restore authority exists."""
    result = verify(identity)
    target = backup.plan()
    target_layout = target["layout"]
    target_manifest = backup._source_manifest()
    blockers = ["APPLY_NOT_IMPLEMENTED"]
    if target_layout != result["archive"]["layout"]:
        blockers.append("LAYOUT_MISMATCH")
    if target_manifest != result["source_manifest_sha256"]:
        blockers.append("SOURCE_MISMATCH")
    if target["running_containers"] not in ([], list(backup.COMPOSE_SERVICES[:2]),
                                            list(backup.COMPOSE_SERVICES)):
        blockers.append("TARGET_STACK_DEGRADED")
    return {**result, "target_layout": target_layout,
            "target_manifest_sha256": target_manifest,
            "target_running_containers": target["running_containers"],
            "target_active_units": target["active_units"],
            "target_offline_ready": target["offline_ready"],
            "same_layout": target_layout == result["archive"]["layout"],
            "same_source": target_manifest == result["source_manifest_sha256"],
            "apply_available": False, "blockers": blockers}


def _target_path(path: str) -> tuple[bool, bool]:
    """Read a target path without following symlinks in any component.

    The result is an advisory snapshot only; there is intentionally no write
    operation that could rely on this check across a race.
    """
    current = backup.ROOT
    parts = Path(path).parts
    if not path.startswith("/") or len(parts) < 2:
        raise Refused("INVALID_TARGET")
    for index, part in enumerate(parts[1:]):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return False, False
        if index + 1 < len(parts) - 1:
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != backup.ROOT_UID or
                    stat.S_IMODE(info.st_mode) & 0o022):
                return False, True
        else:
            return True, stat.S_ISLNK(info.st_mode)
    raise Refused("INVALID_TARGET")


def clean_plan(identity: str) -> CleanArchivePlan:
    """Validate a copied archive and inspect a target without installed state.

    The archive still lives in the private backup directory. No member is
    extracted, no systemd unit is stopped, and no Docker image is installed.
    """
    result = verify(identity)
    sources = backup._sources(result["archive"]["layout"])
    paths = set(TARGET_NAMESPACES) | {source.path for source in sources}
    unsafe = 0
    # Include SovaGrid-named units and helper files unknown to this release.
    # A clean target must not silently adopt a newer or foreign installation.
    for namespace in SCAN_NAMESPACES:
        present, unsafe_path = _target_path(namespace)
        if unsafe_path:
            unsafe += 1
            continue
        if not present:
            continue
        parent = backup._host(namespace)
        parent_info = os.lstat(parent)
        if (not stat.S_ISDIR(parent_info.st_mode) or
                parent_info.st_uid != backup.ROOT_UID or
                stat.S_IMODE(parent_info.st_mode) & 0o022):
            unsafe += 1
            continue
        try:
            descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY |
                                 os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                with os.scandir(descriptor) as entries:
                    paths.update(namespace + "/" + entry.name for entry in entries
                                 if entry.name.startswith("sovagrid-") and
                                 (namespace, entry.name) != (
                                     "/var/lib", "sovagrid-host-backups") and
                                 (namespace, entry.name) != (
                                     "/var/lib", "sovagrid-host-image-exports"))
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise Refused("TARGET_CHECK_UNAVAILABLE") from exc
    conflicts = 0
    for path in sorted(paths):
        present, unsafe_path = _target_path(path)
        conflicts += int(present)
        unsafe += int(unsafe_path)
    identity_conflicts = _identity_conflicts(result["identities"])
    # Top-level namespace scans cannot see type-wide/dash-prefix overrides or
    # another target's wants/requires links. Inspect every standard unit path.
    services = cast("CoreAPI", _sibling("portable_restore_apply.py", "_sovagrid_restore_unit_preflight"))
    try:
        for source in sources:
            if source.path.startswith("/etc/systemd/system/"):
                services.Services(backup.ROOT, {}, uid=backup.ROOT_UID,
                                  gid=backup.ROOT_GID).audit(Path(source.path).name)
    except services.Refused:
        unsafe += 1
    blockers = ["APPLY_NOT_IMPLEMENTED", "DOCKER_IMAGES_NOT_INCLUDED"]
    if conflicts:
        blockers.append("TARGET_STATE_PRESENT")
    if unsafe:
        blockers.append("TARGET_PATH_UNSAFE")
    if identity_conflicts:
        blockers.append("TARGET_IDENTITY_CONFLICT")
    return {**result, "target_kind": "clean",
            "target_empty": not conflicts and not unsafe and not identity_conflicts,
            "target_conflicts": conflicts, "target_unsafe_paths": unsafe,
            "target_identity_conflicts": identity_conflicts,
            "apply_available": False, "blockers": blockers}


def _portable_export_module() -> ExporterAPI:
    # Load only for the explicit portable plan. The exporter validates its
    # own private files, including the transfer receipt, without source-host
    # operation state.
    return cast("ExporterAPI", _sibling("host_image_export.py", "_sovagrid_restore_portable_export"))


def _portable_metadata_hashes(exporter: ExporterAPI, identity: str) -> PortableMetadataHashes:
    """Hash the exact root-owned metadata beside the already bounded image tar.

    The image tar digest alone does not bind the operator's service activation
    receipt. In particular, a second valid receipt can name different units.
    """
    _folder, directory_fd, tar_fd, _record = exporter._artifact(identity)
    try:
        result = {}
        for name, limit, key in (("manifest.json", exporter.MAX_IMAGE_MANIFEST,
                                  "image_manifest_sha256"),
                                 ("receipt.json", exporter.MAX_PORTABLE_RECEIPT,
                                  "portable_receipt_sha256")):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=directory_fd)
            except FileNotFoundError as exc:
                raise Refused("RECEIPT_NOT_FOUND" if name == "receipt.json" else
                              "INVALID_MANIFEST") from exc
            try:
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                        backup.ROOT_UID, backup.ROOT_GID, 0o600):
                    raise Refused("UNSAFE_IMAGE_METADATA")
                raw = exporter._read_exact(fd, limit)
                result[key] = hashlib.sha256(raw).hexdigest()
            finally:
                os.close(fd)
        return cast("PortableMetadataHashes", result)
    finally:
        os.close(tar_fd)
        os.close(directory_fd)


def _verified_portable_pair(exporter: ExporterAPI, identity: str) -> tuple[ImageReply, PortableMetadataHashes]:
    """Verify contents while preventing the exporter from replacing metadata."""
    _folder, root_fd = exporter._output(create=False)
    try:
        try:
            fcntl.flock(root_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refused("BUSY") from exc
        before = _portable_metadata_hashes(exporter, identity)
        artifact = exporter.verify(identity, require_receipt=True)
        after = _portable_metadata_hashes(exporter, identity)
        if before != after:
            raise Refused("IMAGE_METADATA_CHANGED")
        return artifact, after
    finally:
        os.close(root_fd)


def _read_command(args: list[str], *, limit: int = MAX_DOCKER_OUTPUT) -> str | None:
    """Run one bounded local inventory command; no shell or Docker mutation."""
    try:
        command = subprocess.run(args, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if command.returncode != 0 or len(command.stdout) > limit:
        return None
    try:
        return command.stdout.decode("ascii")
    except UnicodeError:
        return None


def _docker_target() -> DockerTarget:
    """Inspect only the target daemon and names a restore could collide with."""
    info = _read_command([*DOCKER, "info", "--format",
                          "{{.OSType}}|{{.Architecture}}|{{.DockerRootDir}}"],
                         limit=4096)
    if info is None:
        return {"available": False, "architecture": None,
                "conflicts": None, "root_free_bytes": None}
    parts = info.strip().split("|")
    if len(parts) != 3 or parts[0] != "linux" or not parts[2].startswith("/") or \
            any(character in parts[2] for character in "\r\n\x00"):
        raise Refused("DOCKER_CHECK_UNAVAILABLE")
    architecture = {"x86_64": "amd64", "aarch64": "arm64",
                    "amd64": "amd64", "arm64": "arm64"}.get(parts[1])
    if architecture is None:
        raise Refused("DOCKER_CHECK_UNAVAILABLE")
    commands = (
        ("image", "ls", "-a", "--format", "{{.Repository}}:{{.Tag}}"),
        ("ps", "-a", "--format", "{{.Names}}"),
        ("network", "ls", "--format", "{{.Name}}"),
        ("volume", "ls", "--format", "{{.Name}}"),
    )
    inventories = []
    for args in commands:
        raw = _read_command([*DOCKER, *args])
        if raw is None:
            raise Refused("DOCKER_CHECK_UNAVAILABLE")
        names = raw.splitlines()
        if len(names) > 4096 or any(not name or len(name) > 256 or
                                     any(character.isspace() for character in name)
                                     for name in names):
            raise Refused("DOCKER_CHECK_UNAVAILABLE")
        inventories.append(names)
    images, containers, networks, volumes = inventories
    conflicts = (sum(re.match(r"^(?:(?:docker\.io/)?library/)?sovagrid-", name)
                     is not None for name in images) +
                 sum(name.startswith(("sovagrid_", "sovagrid-"))
                     for name in containers) +
                 sum(name.startswith(("sovagrid_", "sovagrid-")) for name in networks) +
                 sum(name.startswith(("sovagrid_", "sovagrid-")) for name in volumes))
    try:
        root_free = shutil.disk_usage(parts[2]).free
    except OSError as exc:
        raise Refused("DOCKER_CHECK_UNAVAILABLE") from exc
    return {"available": True, "architecture": architecture,
            "conflicts": conflicts, "root_free_bytes": root_free}


def _occupied_restore_ports() -> int | None:
    raw = _read_command(["/usr/bin/ss", "-H", "-ltn"])
    if raw is None:
        return None
    occupied = set()
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "LISTEN":
            raise Refused("PORT_CHECK_UNAVAILABLE")
        match = re.search(r":([0-9]{1,5})\Z", fields[3])
        if match is None:
            raise Refused("PORT_CHECK_UNAVAILABLE")
        port = int(match.group(1))
        if port in RESTORE_PORTS:
            occupied.add(port)
    return len(occupied)


def _occupied_vpn_ports(ports: list[int]) -> int | None:
    """Count archived WireGuard UDP ports held by any local UDP socket."""
    if not ports:
        return 0
    raw = _read_command(["/usr/bin/ss", "-H", "-aun"])
    if raw is None:
        return None
    occupied = set()
    expected = set(ports)
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 5:
            raise Refused("PORT_CHECK_UNAVAILABLE")
        match = re.search(r":([0-9]{1,5})\Z", fields[3])
        if match is None or int(match.group(1)) > 65535:
            raise Refused("PORT_CHECK_UNAVAILABLE")
        port = int(match.group(1))
        if port in expected:
            occupied.add(port)
    return len(occupied)


def _restore_scratch_free() -> int:
    """Read the staging filesystem through a safe FD without creating state."""
    try:
        try:
            descriptor = backup._safe_open(STAGING, directory=True)
        except FileNotFoundError:
            descriptor = backup._safe_open(STAGING.parent, directory=True)
        try:
            info = os.fstatvfs(descriptor)
            return info.f_bavail * info.f_frsize
        finally:
            os.close(descriptor)
    except (backup.Refused, OSError) as exc:
        raise Refused("TARGET_CHECK_UNAVAILABLE") from exc


def portable_clean_plan(identity: str) -> PortableCleanPlan:
    """Verify a transferred host+image pair and inspect clean-host conflicts.

    This is advisory and grants no restore authority. A future apply must
    revalidate every source FD and target observation under its own locks.
    """
    identity = _id(identity)
    clean = clean_plan(identity)
    try:
        exporter = _portable_export_module()
    except (RuntimeError, ImportError, OSError) as exc:
        raise Refused("IMAGE_PAIR_UNAVAILABLE") from exc
    try:
        artifact, metadata_hashes = _verified_portable_pair(exporter, identity)
    except (exporter.Refused, exporter.backup.Refused, exporter.restore.Refused,
            OSError, ValueError, TypeError, AttributeError) as exc:
        code = str(exc) if isinstance(exc, exporter.Refused) else "IMAGE_PAIR_INVALID"
        raise Refused(code) from None
    if (not isinstance(artifact, dict) or artifact.get("verified") is not True or
            type(artifact.get("bytes")) is not int or
            not 0 < artifact["bytes"] <= exporter.MAX_IMAGE_BYTES or
            type(artifact.get("image_count")) is not int or
            not isinstance(artifact.get("receipt"), dict) or
            not isinstance(artifact.get("platforms"), dict)):
        raise Refused("IMAGE_PAIR_INVALID")
    receipt = cast("PortableReceipt", artifact["receipt"])
    if (receipt.get("host_archive_id") != identity or
            receipt.get("source_manifest_sha256") != clean["source_manifest_sha256"] or
            any(not isinstance(receipt.get(key), str) or
                SHA.fullmatch(cast(str, receipt[key])) is None
                for key in ("host_archive_sha256", "images_sha256")) or
            not isinstance(receipt.get("images"), dict) or
            set(artifact["platforms"]) != set(receipt["images"]) or
            type(artifact["image_count"]) is not int or
            artifact["image_count"] != len(artifact["platforms"]) or
            any(platform not in ({"os": "linux", "architecture": "amd64"},
                                 {"os": "linux", "architecture": "arm64"})
                for platform in artifact["platforms"].values())):
        raise Refused("IMAGE_PAIR_INVALID")
    docker = _docker_target()
    ports = _occupied_restore_ports()
    vpn_ports = (_occupied_vpn_ports(clean.get("vpn_udp_ports", []))
                 if clean.get("vpn_ports_verified", True) else None)
    try:
        root_free = min(shutil.disk_usage(backup.ROOT).free, _restore_scratch_free())
    except OSError as exc:
        raise Refused("TARGET_CHECK_UNAVAILABLE") from exc
    required_free = (clean["uncompressed_bytes"] +
                     4 * artifact["bytes"] + exporter.MAX_IMAGE_BYTES + MIN_RESTORE_FREE)
    platform_match = (docker["available"] and
                      all(platform == {"os": "linux",
                                       "architecture": docker["architecture"]}
                          for platform in artifact["platforms"].values()))
    blockers = [code for code in clean["blockers"]
                if code not in ("DOCKER_IMAGES_NOT_INCLUDED", "APPLY_NOT_IMPLEMENTED")]
    if not docker["available"]:
        blockers.append("DOCKER_UNAVAILABLE")
    elif not platform_match:
        blockers.append("PLATFORM_MISMATCH")
    if docker["conflicts"]:
        blockers.append("DOCKER_STATE_PRESENT")
    if ports is None:
        blockers.append("PORT_CHECK_UNAVAILABLE")
    elif ports:
        blockers.append("PORT_IN_USE")
    if not clean.get("vpn_ports_verified", True):
        blockers.append("VPN_PORT_UNVERIFIED")
    elif vpn_ports is None:
        blockers.append("PORT_CHECK_UNAVAILABLE")
    elif vpn_ports:
        blockers.append("PORT_IN_USE")
    if root_free < required_free or (docker["root_free_bytes"] is not None and
                                    docker["root_free_bytes"] < 4 * artifact["bytes"] +
                                    MIN_RESTORE_FREE):
        blockers.append("DISK_SPACE")
    physical_blockers = list(dict.fromkeys(blockers))
    supported = _portable_backend_supported()
    result: PortableReviewFields = {**clean, "portable_verified": True,
            "host_archive_sha256": cast(str, receipt["host_archive_sha256"]),
            "images_sha256": receipt["images_sha256"],
            **metadata_hashes,
            "image_count": artifact["image_count"], "image_bytes": artifact["bytes"],
            "image_platforms": artifact["platforms"],
            "target_docker_available": docker["available"],
            "target_docker_architecture": docker["architecture"],
            "target_docker_conflicts": docker["conflicts"],
            "target_ports_in_use": ports, "target_vpn_ports_in_use": vpn_ports,
            "target_free_bytes": root_free,
            "required_free_bytes": required_free,
            "target_empty": clean["target_empty"] and not docker["conflicts"] and
                            ports == 0 and vpn_ports == 0 and
                            clean.get("vpn_ports_verified", True),
            "backend_supported": supported, "target_ready": not physical_blockers,
            "apply_available": False,  # A final staged resource review is still required.
            "blockers": ([] if supported else ["APPLY_NOT_IMPLEMENTED"]) + physical_blockers}
    return {**result, "review_sha256": _portable_review_sha256(identity, result)}


def _portable_review_sha256(identity: str, plan_result: PortableReviewFields) -> str:
    """Bind one explicit review to the pair and relevant clean-host observations.

    Exact free byte counts vary harmlessly as journals grow; the disk-space
    decision is captured by the blocker list and rechecked before staging.
    """
    review = {"protocol": "sovagrid-portable-restore-review-v1",
              "id": _id(identity),
              "archive_sha256": plan_result["host_archive_sha256"],
              "source_manifest_sha256": plan_result["source_manifest_sha256"],
              "images_sha256": plan_result["images_sha256"],
              "image_manifest_sha256": plan_result["image_manifest_sha256"],
              "portable_receipt_sha256": plan_result["portable_receipt_sha256"],
              "image_bytes": plan_result["image_bytes"],
              "image_platforms": plan_result["image_platforms"],
              "target_docker_architecture": plan_result["target_docker_architecture"],
              "target_empty": plan_result["target_empty"],
              "target_conflicts": plan_result["target_conflicts"],
              "target_unsafe_paths": plan_result["target_unsafe_paths"],
              "target_identity_conflicts": plan_result["target_identity_conflicts"],
              "target_docker_conflicts": plan_result["target_docker_conflicts"],
              "target_ports_in_use": plan_result["target_ports_in_use"],
              "target_vpn_ports_in_use": plan_result["target_vpn_ports_in_use"],
              "blockers": [code for code in plan_result["blockers"] if code != "APPLY_NOT_IMPLEMENTED"]}
    raw = json.dumps(review, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _staging_root() -> tuple[Path, int]:
    """Create/open the one root-only staging namespace without following links."""
    present, unsafe = _target_path("/var/lib")
    if not present or unsafe:
        raise Refused("UNSAFE_STAGE")
    parent_fd = backup._safe_open(Path("/var/lib"), directory=True)
    try:
        parent_info = os.fstat(parent_fd)
        if (parent_info.st_uid != backup.ROOT_UID or
                stat.S_IMODE(parent_info.st_mode) & 0o022):
            raise Refused("UNSAFE_STAGE")
        name = STAGING.name
        created = False
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            created = True
            os.fsync(parent_fd)
        except FileExistsError:
            pass
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     os.O_CLOEXEC, dir_fd=parent_fd)
        if created:
            info = os.fstat(fd)
            if (info.st_uid, info.st_gid) != (backup.ROOT_UID, backup.ROOT_GID):
                os.fchown(fd, backup.ROOT_UID, backup.ROOT_GID)
            os.fchmod(fd, 0o700)
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or
                (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) !=
                (backup.ROOT_UID, backup.ROOT_GID, 0o700)):
            os.close(fd)
            raise Refused("UNSAFE_STAGE")
        return backup._host(STAGING), fd
    finally:
        os.close(parent_fd)


def _stage_parent(root_fd: int, components: list[str]) -> int:
    """Open a private destination directory, creating only root:root 0700 dirs."""
    fd = os.dup(root_fd)
    try:
        for name in components:
            created = False
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
                created = True
            except FileExistsError:
                pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=fd)
            if created:
                info = os.fstat(child)
                if (info.st_uid, info.st_gid) != (backup.ROOT_UID, backup.ROOT_GID):
                    os.fchown(child, backup.ROOT_UID, backup.ROOT_GID)
                os.fchmod(child, 0o700)
            info = os.fstat(child)
            if (not stat.S_ISDIR(info.st_mode) or
                    (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) !=
                    (backup.ROOT_UID, backup.ROOT_GID, 0o700)):
                os.close(child)
                raise Refused("UNSAFE_STAGE")
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _materialize(fd: int, root_fd: int, manifest: backup.ArchiveManifest, sources: tuple[backup.Source, ...],
                 expected: ArchiveInspection, *, deadline: float) -> None:
    """Copy only already-validated regular members into the private tree."""
    os.lseek(fd, 0, os.SEEK_SET)
    seen: set[str] = set()
    directories: set[str] = set()
    total = 0
    try:
        with os.fdopen(os.dup(fd), "rb") as archive_file:
            with tarfile.open(fileobj=archive_file, mode="r|gz") as archive:
                for member in archive:
                    if time.monotonic() > deadline:
                        raise Refused("TIME_LIMIT")
                    path, directory = _member_path(member)
                    if path in seen or len(seen) >= backup.MAX_FILES:
                        raise Refused("INVALID_ARCHIVE")
                    _check_member(path, member, directory, sources, directories)
                    seen.add(path)
                    if directory:
                        directories.add(path)
                    components = path.lstrip("/").split("/")
                    parent_fd = _stage_parent(root_fd, components[:-1])
                    try:
                        name = components[-1]
                        if directory:
                            child_fd = _stage_parent(parent_fd, [name])
                            os.close(child_fd)
                            continue
                        total += member.size
                        if total > backup.MAX_BYTES:
                            raise Refused("SIZE_LIMIT")
                        stream = archive.extractfile(member)
                        if stream is None:
                            raise Refused("INVALID_ARCHIVE")
                        file_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                          os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                          dir_fd=parent_fd)
                        try:
                            info = os.fstat(file_fd)
                            if (info.st_uid, info.st_gid) != (backup.ROOT_UID,
                                                               backup.ROOT_GID):
                                os.fchown(file_fd, backup.ROOT_UID, backup.ROOT_GID)
                            os.fchmod(file_fd, 0o600)
                            info = os.fstat(file_fd)
                            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                                    backup.ROOT_UID, backup.ROOT_GID, 0o600):
                                raise Refused("UNSAFE_STAGE")
                            remaining = member.size
                            while remaining:
                                if time.monotonic() > deadline:
                                    raise Refused("TIME_LIMIT")
                                block = stream.read(min(1024 * 1024, remaining))
                                if not block:
                                    raise Refused("INVALID_ARCHIVE")
                                view = memoryview(block)
                                while view:
                                    written = os.write(file_fd, view)
                                    if written <= 0:
                                        raise Refused("IO_ERROR")
                                    view = view[written:]
                                remaining -= len(block)
                            os.fsync(file_fd)
                        finally:
                            os.close(file_fd)
                    finally:
                        os.close(parent_fd)
    except (tarfile.TarError, EOFError, ValueError, OverflowError) as exc:
        raise Refused("INVALID_ARCHIVE") from exc
    if len(seen) != expected["entries"] or total != expected["uncompressed_bytes"]:
        raise Refused("ARCHIVE_CHANGED")


def _sync_stage_directories(path: Path) -> None:
    for directory, children, files in os.walk(path, topdown=False, followlinks=False):
        for name in children + files:
            item = Path(directory) / name
            if item.is_symlink():
                raise Refused("UNSAFE_STAGE")
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _stage_tree_digest(path: Path, *, deadline: float) -> str:
    """Hash every sealed staged item, including unexpected entries."""
    digest = hashlib.sha256()
    count = 0
    total = 0
    for directory, children, files in os.walk(path, topdown=True, followlinks=False):
        if time.monotonic() > deadline:
            raise Refused("TIME_LIMIT")
        children.sort()
        files.sort()
        root = Path(directory)
        for name in children + files:
            if root == path and name == "receipt.json":
                continue
            item = root / name
            info = os.lstat(item)
            relative = item.relative_to(path).as_posix()
            if (info.st_uid, info.st_gid) != (backup.ROOT_UID, backup.ROOT_GID):
                raise Refused("UNSAFE_STAGE")
            count += 1
            if count > backup.MAX_FILES * 32:
                raise Refused("FILE_LIMIT")
            if stat.S_ISDIR(info.st_mode):
                if stat.S_IMODE(info.st_mode) != 0o700:
                    raise Refused("UNSAFE_STAGE")
                digest.update(b"D\0" + relative.encode("utf-8") + b"\0")
            elif stat.S_ISREG(info.st_mode):
                if stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
                    raise Refused("UNSAFE_STAGE")
                total += info.st_size
                if total > backup.MAX_BYTES:
                    raise Refused("SIZE_LIMIT")
                item_fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    before = _fingerprint(os.fstat(item_fd))
                    file_digest = hashlib.sha256()
                    remaining = info.st_size
                    while remaining:
                        if time.monotonic() > deadline:
                            raise Refused("TIME_LIMIT")
                        block = os.read(item_fd, min(1024 * 1024, remaining))
                        if not block:
                            raise Refused("STAGE_CHANGED")
                        file_digest.update(block)
                        remaining -= len(block)
                    if _fingerprint(os.fstat(item_fd)) != before:
                        raise Refused("STAGE_CHANGED")
                finally:
                    os.close(item_fd)
                digest.update(b"F\0" + relative.encode("utf-8") + b"\0" +
                              str(info.st_size).encode("ascii") + b"\0" +
                              file_digest.digest())
            else:
                raise Refused("UNSAFE_STAGE")
    return digest.hexdigest()


def stage_status(identity: str, *, _root_fd: int | None = None) -> StageStatus:
    """Recheck the private tree and the original archive without changing it."""
    _require_root()
    identity = _id(identity)
    present, unsafe = _target_path("/var/lib")
    if not present or unsafe:
        raise Refused("UNSAFE_STAGE")
    try:
        root_fd = (backup._safe_open(STAGING, directory=True) if _root_fd is None
                   else os.dup(_root_fd))
    except FileNotFoundError as exc:
        raise Refused("STAGE_NOT_FOUND") from exc
    try:
        root_info = os.fstat(root_fd)
        if (root_info.st_uid, root_info.st_gid, stat.S_IMODE(root_info.st_mode)) != (
                backup.ROOT_UID, backup.ROOT_GID, 0o700):
            raise Refused("UNSAFE_STAGE")
        if _root_fd is None:
            try:
                fcntl.flock(root_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused("BUSY") from exc
        try:
            stage_fd = os.open(identity, os.O_RDONLY | os.O_DIRECTORY |
                               os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
        except FileNotFoundError as exc:
            raise Refused("STAGE_NOT_FOUND") from exc
        try:
            info = os.fstat(stage_fd)
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                    backup.ROOT_UID, backup.ROOT_GID, 0o700):
                raise Refused("UNSAFE_STAGE")
            receipt_fd = os.open("receipt.json", os.O_RDONLY | os.O_NOFOLLOW |
                                 os.O_CLOEXEC, dir_fd=stage_fd)
            try:
                info = os.fstat(receipt_fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        info.st_size > 2048 or
                        (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                            backup.ROOT_UID, backup.ROOT_GID, 0o600)):
                    raise Refused("UNSAFE_STAGE")
                raw = os.read(receipt_fd, 2049)
            finally:
                os.close(receipt_fd)
        finally:
            os.close(stage_fd)
        try:
            receipt = json.loads(raw, object_pairs_hook=_unique)
        except (Refused, ValueError, UnicodeError) as exc:
            raise Refused("INVALID_STAGE") from exc
        if (not isinstance(receipt, dict) or set(receipt) != {
                "protocol", "id", "archive_sha256", "source_manifest_sha256",
                "entries", "uncompressed_bytes", "tree_sha256", "staged_at"} or
                receipt["protocol"] != STAGE_PROTOCOL or receipt["id"] != identity or
                type(receipt["entries"]) is not int or
                not 0 < receipt["entries"] <= backup.MAX_FILES or
                type(receipt["uncompressed_bytes"]) is not int or
                not 0 <= receipt["uncompressed_bytes"] <= backup.MAX_BYTES or
                not isinstance(receipt["tree_sha256"], str) or
                SHA.fullmatch(receipt["tree_sha256"]) is None or
                not isinstance(receipt["staged_at"], str) or
                len(receipt["staged_at"]) > 40):
            raise Refused("INVALID_STAGE")
        verified = verify(identity)
        archive_fd, manifest = _archive_fd(identity)
        os.close(archive_fd)
        if (receipt["archive_sha256"] != manifest["sha256"] or
                receipt["source_manifest_sha256"] != verified["source_manifest_sha256"] or
                receipt["entries"] != verified["entries"] or
                receipt["uncompressed_bytes"] != verified["uncompressed_bytes"]):
            raise Refused("STAGE_CHANGED")
        if _stage_tree_digest(backup._host(STAGING) / identity,
                              deadline=time.monotonic() + backup.MAX_SECONDS) != receipt[
                                  "tree_sha256"] or receipt["tree_sha256"] != verified[
                                      "materialized_tree_sha256"]:
            raise Refused("STAGE_CHANGED")
        return {"ok": True, "protocol": STAGE_PROTOCOL, "id": identity,
                "staged": True, "verified": True, "entries": receipt["entries"],
                "uncompressed_bytes": receipt["uncompressed_bytes"],
                "tree_sha256": receipt["tree_sha256"],
                "apply_available": False,
                "blockers": ["APPLY_NOT_IMPLEMENTED", "DOCKER_IMAGES_NOT_INCLUDED"]}
    finally:
        os.close(root_fd)


def stage(identity: str) -> StageCreated:
    """Atomically publish a sealed private copy; never touch live paths."""
    _require_root()
    identity = _id(identity)
    preview = clean_plan(identity)
    if not preview["target_empty"]:
        raise Refused("TARGET_NOT_CLEAN")
    stage_root, root_fd = _staging_root()
    temporary: Path | None = None
    try:
        try:
            fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refused("BUSY") from exc
        if os.path.lexists(stage_root / identity):
            raise Refused("STAGE_EXISTS")
        deadline = time.monotonic() + 4 * backup.MAX_SECONDS
        archive_fd, manifest = _archive_fd(identity)
        try:
            before = _hash_archive(archive_fd, manifest, deadline=deadline)
            sources = backup._sources(manifest["layout"])
            inspected = _inspect_tar(archive_fd, manifest, sources, deadline=deadline)
            if shutil.disk_usage(stage_root).free < (inspected["uncompressed_bytes"] +
                                                    backup.MIN_FREE):
                raise Refused("DISK_SPACE")
            temp_name = "." + identity + "." + uuid.uuid4().hex + ".tmp"
            os.mkdir(temp_name, 0o700, dir_fd=root_fd)
            temporary = stage_root / temp_name
            temp_fd = os.open(temp_name, os.O_RDONLY | os.O_DIRECTORY |
                              os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            try:
                info = os.fstat(temp_fd)
                if (info.st_uid, info.st_gid) != (backup.ROOT_UID, backup.ROOT_GID):
                    os.fchown(temp_fd, backup.ROOT_UID, backup.ROOT_GID)
                os.fchmod(temp_fd, 0o700)
                _materialize(archive_fd, temp_fd, manifest, sources, inspected,
                             deadline=deadline)
                _hash_archive(archive_fd, manifest, deadline=deadline)
                if _fingerprint(os.fstat(archive_fd)) != before:
                    raise Refused("ARCHIVE_CHANGED")
                tree_sha = _stage_tree_digest(temporary, deadline=deadline)
                if tree_sha != inspected["materialized_tree_sha256"]:
                    raise Refused("STAGE_CHANGED")
                receipt = {"protocol": STAGE_PROTOCOL, "id": identity,
                           "archive_sha256": manifest["sha256"],
                           "source_manifest_sha256": manifest["source_manifest_sha256"],
                           "entries": inspected["entries"],
                           "uncompressed_bytes": inspected["uncompressed_bytes"],
                           "tree_sha256": tree_sha,
                           "staged_at": datetime.now(timezone.utc).isoformat()}
                raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) +
                       "\n").encode()
                receipt_fd = os.open("receipt.json", os.O_WRONLY | os.O_CREAT |
                                     os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     0o600, dir_fd=temp_fd)
                try:
                    info = os.fstat(receipt_fd)
                    if (info.st_uid, info.st_gid) != (backup.ROOT_UID, backup.ROOT_GID):
                        os.fchown(receipt_fd, backup.ROOT_UID, backup.ROOT_GID)
                    os.fchmod(receipt_fd, 0o600)
                    view = memoryview(raw)
                    while view:
                        written = os.write(receipt_fd, view)
                        if written <= 0:
                            raise Refused("IO_ERROR")
                        view = view[written:]
                    os.fsync(receipt_fd)
                finally:
                    os.close(receipt_fd)
            finally:
                os.close(temp_fd)
            _sync_stage_directories(temporary)
            if os.path.lexists(stage_root / identity):
                raise Refused("STAGE_EXISTS")
            os.rename(temp_name, identity, src_dir_fd=root_fd, dst_dir_fd=root_fd)
            temporary = None
            os.fsync(root_fd)
            return {"ok": True, "protocol": STAGE_PROTOCOL, "id": identity,
                    "staged": True, "entries": inspected["entries"],
                    "uncompressed_bytes": inspected["uncompressed_bytes"],
                    "apply_available": False,
                    "blockers": ["APPLY_NOT_IMPLEMENTED", "DOCKER_IMAGES_NOT_INCLUDED"]}
        finally:
            os.close(archive_fd)
    finally:
        if temporary is not None:
            shutil.rmtree(temporary)
        os.close(root_fd)


def _portable_marker_name(identity: str) -> str:
    return ".portable-" + _id(identity) + ".json"


def _read_portable_marker(root_fd: int, identity: str) -> StageMarker:
    try:
        fd = os.open(_portable_marker_name(identity), os.O_RDONLY |
                     os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
    except FileNotFoundError as exc:
        raise Refused("PORTABLE_STAGE_NOT_FOUND") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_size > 4096 or
                (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) !=
                (backup.ROOT_UID, backup.ROOT_GID, 0o600)):
            raise Refused("UNSAFE_STAGE")
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    try:
        receipt = json.loads(raw, object_pairs_hook=_unique)
    except (Refused, ValueError, UnicodeError) as exc:
        raise Refused("INVALID_PORTABLE_STAGE") from exc
    digests = ("review_sha256", "archive_sha256", "source_manifest_sha256",
               "images_sha256", "image_manifest_sha256",
               "portable_receipt_sha256", "tree_sha256")
    if (not isinstance(receipt, dict) or set(receipt) !=
            {"protocol", "id", "review_sha256", "archive_sha256",
             "source_manifest_sha256", "images_sha256",
             "image_manifest_sha256", "portable_receipt_sha256", "image_bytes",
             "tree_sha256", "created_at"} or
            receipt["protocol"] != PORTABLE_STAGE_PROTOCOL or
            receipt["id"] != identity or
            any(not isinstance(receipt[key], str) or SHA.fullmatch(cast(str, receipt[key])) is None
                for key in digests) or
            type(receipt["image_bytes"]) is not int or
            not 0 < receipt["image_bytes"] <= 8 * 1024**3 or
            not isinstance(receipt["created_at"], str) or
            len(receipt["created_at"]) > 40):
        raise Refused("INVALID_PORTABLE_STAGE")
    return cast("StageMarker", receipt)


def _rename_noreplace(root_fd: int, temporary: str, final: str) -> None:
    """Publish a fully synced marker without replacing another operation."""
    if not sys.platform.startswith("linux"):
        raise Refused("UNSUPPORTED_PLATFORM")
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise Refused("UNSUPPORTED_PLATFORM")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(root_fd, temporary.encode("ascii"), root_fd,
              final.encode("ascii"), 1) != 0:  # RENAME_NOREPLACE
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise Refused("PORTABLE_STAGE_EXISTS")
        raise Refused("IO_ERROR")


def _verify_staged_units(identity: str, receipt: PortableReceipt) -> list[str]:
    """Bind every v2 managed unit (or v1 active unit) to staged archive bytes."""
    units = receipt.get("active_units")
    hashes = receipt.get("unit_hashes")
    allowed = (backup.WRITERS["full"] | backup.WRITERS["hub-only"] |
               backup.AMNEZIA_WRITERS)
    if (not isinstance(units, list) or len(units) > 32 or
            any(not isinstance(unit, str) for unit in units) or
            len(set(units)) != len(units) or
            not isinstance(hashes, dict) or set(hashes) != set(units) or
            any(not isinstance(unit, str) or unit not in allowed or
                not isinstance(hashes[unit], str) or
                SHA.fullmatch(hashes[unit]) is None for unit in units)):
        raise Refused("PORTABLE_STAGE_CHANGED")
    states = receipt.get("unit_states")
    if receipt.get("protocol") == PORTABLE_RECEIPT_V2 and states is None:
        raise Refused("PORTABLE_STAGE_CHANGED")
    if states is not None:
        if (receipt.get("protocol") != PORTABLE_RECEIPT_V2 or
                not isinstance(states, dict) or len(states) > MAX_UNIT_STATES):
            raise Refused("PORTABLE_STAGE_CHANGED")
        managed = {Path(source.path).name for layout in ("full", "hub-only")
                   for source in backup._sources(layout)
                   if source.kind == "file" and source.path.startswith(
                       "/etc/systemd/system/sovagrid-")}
        present = {name for name in managed if os.path.lexists(backup._host(
            STAGING / identity / "etc/systemd/system" / name))}
        if (set(states) != present or
                any(not isinstance(name, str) or name not in managed or
                    not isinstance(state, dict) or
                    set(state) != {"active", "enablement", "sha256"} or
                    type(state["active"]) is not bool or
                    not isinstance(state["enablement"], str) or
                    state["enablement"] not in ENABLEMENT_STATES or
                    not isinstance(state["sha256"], str) or
                    SHA.fullmatch(state["sha256"]) is None
                    for name, state in states.items()) or
                set(units) != {name for name, state in states.items()
                               if name in allowed and state["active"]} or
                any(states[name]["sha256"] != digest or
                    not states[name]["active"] for name, digest in hashes.items())):
            raise Refused("PORTABLE_STAGE_CHANGED")
    for unit in (states if states is not None else hashes):
        path = STAGING / identity / "etc/systemd/system" / unit
        try:
            fd = backup._safe_open(path)
        except (OSError, backup.Refused) as exc:
            raise Refused("PORTABLE_STAGE_CHANGED") from exc
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    not 0 < info.st_size <= 128 * 1024 or
                    (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) !=
                    (backup.ROOT_UID, backup.ROOT_GID, 0o600)):
                raise Refused("PORTABLE_STAGE_CHANGED")
            digest = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                block = os.read(fd, min(65536, remaining))
                if not block:
                    raise Refused("PORTABLE_STAGE_CHANGED")
                digest.update(block)
                remaining -= len(block)
            expected = states[unit]["sha256"] if states is not None else hashes[unit]
            if (digest.hexdigest() != expected or
                    _fingerprint(os.fstat(fd)) != _fingerprint(info)):
                raise Refused("PORTABLE_STAGE_CHANGED")
        finally:
            os.close(fd)
    return sorted(units)


def _portable_backend_supported() -> bool:
    return getattr(_sibling("portable_restore_apply.py", "_sovagrid_restore_capabilities"), "APPLY_ENABLED", False) is True


def portable_stage_status(identity: str, *, _root_fd: int | None = None) -> PortableStageStatus:
    """Recheck the sealed host tree and exact image pair without applying it."""
    _require_root()
    identity = _id(identity)
    stage_result = (stage_status(identity) if _root_fd is None else
                    stage_status(identity, _root_fd=_root_fd))
    try:
        root_fd = (backup._safe_open(STAGING, directory=True) if _root_fd is None
                   else os.dup(_root_fd))
    except FileNotFoundError as exc:
        raise Refused("PORTABLE_STAGE_NOT_FOUND") from exc
    try:
        if _root_fd is None:
            try:
                fcntl.flock(root_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused("BUSY") from exc
        marker = _read_portable_marker(root_fd, identity)
    finally:
        os.close(root_fd)
    try:
        exporter = _portable_export_module()
    except (RuntimeError, ImportError, OSError) as exc:
        raise Refused("IMAGE_PAIR_UNAVAILABLE") from exc
    try:
        artifact, metadata_hashes = _verified_portable_pair(exporter, identity)
    except (exporter.Refused, exporter.backup.Refused,
            exporter.restore.Refused) as exc:
        raise Refused(str(exc)) from None
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise Refused("IMAGE_PAIR_INVALID") from exc
    receipt = artifact.get("receipt") if isinstance(artifact, dict) else None
    if (not isinstance(receipt, dict) or artifact.get("verified") is not True or
            marker["archive_sha256"] != receipt.get("host_archive_sha256") or
            marker["source_manifest_sha256"] != receipt.get("source_manifest_sha256") or
            marker["images_sha256"] != receipt.get("images_sha256") or
            marker["image_manifest_sha256"] != metadata_hashes["image_manifest_sha256"] or
            marker["portable_receipt_sha256"] != metadata_hashes["portable_receipt_sha256"] or
            marker["image_bytes"] != artifact.get("bytes") or
            marker["tree_sha256"] != stage_result["tree_sha256"]):
        raise Refused("PORTABLE_STAGE_CHANGED")
    active_units = _verify_staged_units(identity, receipt)
    return {"ok": True, "protocol": PORTABLE_STAGE_PROTOCOL, "id": identity,
            "staged": True, "verified": True,
            "active_units": active_units,
            "receipt_protocol": receipt.get("protocol"),
            "review_sha256": marker["review_sha256"],
            "tree_sha256": marker["tree_sha256"],
            "host_archive_sha256": marker["archive_sha256"],
            "images_sha256": marker["images_sha256"],
            "image_manifest_sha256": marker["image_manifest_sha256"],
            "portable_receipt_sha256": marker["portable_receipt_sha256"],
            "image_bytes": marker["image_bytes"],
            "backend_supported": _portable_backend_supported(),
            "apply_available": False,
            "blockers": ([] if _portable_backend_supported() else ["APPLY_NOT_IMPLEMENTED"]) +
                        (["RECEIPT_V1_UNSUPPORTED"] if receipt.get("protocol") == PORTABLE_RECEIPT_V1 else [])}


def portable_stage(identity: str, expected_review_sha256: str) -> PortableStageStatus:
    """Seal a reviewed portable pair; resumable after an interrupted marker write."""
    _require_root()
    identity = _id(identity)
    if (not isinstance(expected_review_sha256, str) or
            SHA.fullmatch(expected_review_sha256) is None):
        raise Refused("INVALID_REVIEW")
    preview = portable_clean_plan(identity)
    if preview["review_sha256"] != expected_review_sha256:
        raise Refused("STALE_REVIEW")
    if not preview["target_empty"] or preview.get("target_ready") is not True:
        raise Refused("TARGET_NOT_READY")
    try:
        staged = stage_status(identity)
    except Refused as exc:
        if str(exc) != "STAGE_NOT_FOUND":
            raise
        stage(identity)
        staged = stage_status(identity)
    # Staging itself consumes disk space, so a second clean-plan would compare
    # a different free-space snapshot to the one the administrator reviewed.
    # This phase changes no live path. The final status verifies both sealed
    # artifacts again; a future apply must repeat target checks under its own
    # transaction lock before touching services or installed state.
    marker = {"protocol": PORTABLE_STAGE_PROTOCOL, "id": identity,
              "review_sha256": expected_review_sha256,
              "archive_sha256": preview["host_archive_sha256"],
              "source_manifest_sha256": preview["source_manifest_sha256"],
              "images_sha256": preview["images_sha256"],
              "image_manifest_sha256": preview["image_manifest_sha256"],
              "portable_receipt_sha256": preview["portable_receipt_sha256"],
              "image_bytes": preview["image_bytes"],
              "tree_sha256": staged["tree_sha256"],
              "created_at": datetime.now(timezone.utc).isoformat()}
    raw = (json.dumps(marker, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(raw) > 4096:
        raise Refused("INVALID_PORTABLE_STAGE")
    root_fd = backup._safe_open(STAGING, directory=True)
    temporary = ".portable-" + identity + "." + uuid.uuid4().hex + ".tmp"
    already = False
    try:
        try:
            fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refused("BUSY") from exc
        try:
            old = _read_portable_marker(root_fd, identity)
        except Refused as exc:
            if str(exc) != "PORTABLE_STAGE_NOT_FOUND":
                raise
        else:
            if old["review_sha256"] != expected_review_sha256:
                raise Refused("PORTABLE_STAGE_EXISTS")
            already = True
        if not already:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root_fd)
            try:
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid) != (backup.ROOT_UID, backup.ROOT_GID):
                    os.fchown(fd, backup.ROOT_UID, backup.ROOT_GID)
                os.fchmod(fd, 0o600)
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                        backup.ROOT_UID, backup.ROOT_GID, 0o600):
                    raise Refused("UNSAFE_STAGE")
                view = memoryview(raw)
                while view:
                    count = os.write(fd, view)
                    if count <= 0:
                        raise Refused("IO_ERROR")
                    view = view[count:]
                os.fsync(fd)
            finally:
                os.close(fd)
            _rename_noreplace(root_fd, temporary, _portable_marker_name(identity))
            os.fsync(root_fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=root_fd)
        except FileNotFoundError:
            pass
        os.close(root_fd)
    return portable_stage_status(identity)


def _portable_apply_preview_base(identity: str, *, _root_fd: int | None = None) -> ApplyPreview:
    """Internal sealed-pair/target observation, extended by the common planner."""
    _require_root()
    identity = _id(identity)
    staged = (portable_stage_status(identity) if _root_fd is None else
              portable_stage_status(identity, _root_fd=_root_fd))
    target = portable_clean_plan(identity)
    blockers = [code for code in target["blockers"]
                if code != "APPLY_NOT_IMPLEMENTED"]
    if not target["target_empty"]:
        blockers.append("TARGET_NOT_CLEAN")
    if staged["review_sha256"] != target["review_sha256"]:
        blockers.append("STALE_REVIEW")
    if staged.get("receipt_protocol") == PORTABLE_RECEIPT_V1:
        blockers.append("RECEIPT_V1_UNSUPPORTED")
    bounded = list(dict.fromkeys(blockers))
    record: BaseApplyReview = {"protocol": "sovagrid-portable-restore-apply-review-v1",
              "id": identity,
              "stage_review_sha256": staged["review_sha256"],
              "target_review_sha256": target["review_sha256"],
              "tree_sha256": staged["tree_sha256"],
              "host_archive_sha256": staged["host_archive_sha256"],
              "images_sha256": staged["images_sha256"],
              "image_manifest_sha256": staged["image_manifest_sha256"],
              "portable_receipt_sha256": staged["portable_receipt_sha256"],
              "active_units": staged["active_units"],
              "blockers": bounded}
    digest = hashlib.sha256(json.dumps(record, sort_keys=True,
                                       separators=(",", ":")).encode("ascii")).hexdigest()
    return {"ok": True, "protocol": record["protocol"], "id": identity,
            "verified": True, "staged": True,
            "apply_review_sha256": digest,
            "stage_review_sha256": staged["review_sha256"],
            "target_review_sha256": target["review_sha256"],
            "active_units": staged["active_units"],
            "target_ready": not bounded,
            "target_empty": target["target_empty"],
            "target_conflicts": target["target_conflicts"],
            "target_unsafe_paths": target["target_unsafe_paths"],
            "target_identity_conflicts": target["target_identity_conflicts"],
            "target_docker_conflicts": target["target_docker_conflicts"],
            "target_ports_in_use": target["target_ports_in_use"],
            "target_vpn_ports_in_use": target["target_vpn_ports_in_use"],
            "target_free_bytes": target["target_free_bytes"],
            "required_free_bytes": target["required_free_bytes"],
            "apply_available": False,
            "blockers": ["APPLY_NOT_IMPLEMENTED", *bounded]}


def portable_apply_preview(identity: str, *, _root_fd: int | None = None) -> ApplyPreview:
    # The internal base reads use an already held stage descriptor. The
    # public preview also checks the exact live resource/dependency policy.
    if _root_fd is not None:
        return _portable_apply_preview_base(identity, _root_fd=_root_fd)
    transaction = cast("CoreAPI", _sibling("portable_restore_apply.py", "_sovagrid_portable_restore_preview"))
    try:
        return transaction.preview_host(cast("RestoreAPI", sys.modules[__name__]), identity)
    except transaction.Refused as exc:
        raise Refused(str(exc)) from None


def _portable_transaction(command: str, identity: str, review: str | None = None) -> ApplyStatus | RetryReply:
    transaction = cast("CoreAPI", _sibling("portable_restore_apply.py", "_sovagrid_portable_restore_apply"))
    try:
        if command == "portable-apply":
            return transaction.apply_host(cast("RestoreAPI", sys.modules[__name__]), identity, cast(str, review))
        if command == "portable-apply-recover":
            return transaction.recover_host(cast("RestoreAPI", sys.modules[__name__]), identity)
        if command == "portable-apply-retry":
            return transaction.retry_host(cast("RestoreAPI", sys.modules[__name__]), identity, cast(str, review))
        return transaction.host_status(cast("RestoreAPI", sys.modules[__name__]), identity)
    except transaction.Refused as exc:
        raise Refused(str(exc)) from None
    except RuntimeError as exc:
        # Sibling validators have distinct Refused classes. Preserve only
        # their bounded machine codes, never a traceback/private path.
        code = str(exc)
        raise Refused(code if re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code) else
                      "RESTORE_FAILED") from None


def main(argv: list[str]) -> int:
    try:
        if ((len(argv) != 2 or argv[0] not in
             ("verify", "plan", "clean-plan", "portable-clean-plan",
              "stage", "stage-status", "portable-stage-status",
              "portable-apply-preview", "portable-apply-status", "portable-apply-recover")) and
            (len(argv) != 3 or argv[0] not in ("portable-stage", "portable-apply", "portable-apply-retry"))):
            raise Refused("USAGE")
        result = (verify(argv[1]) if argv[0] == "verify" else
                  clean_plan(argv[1]) if argv[0] == "clean-plan" else
                  portable_clean_plan(argv[1]) if argv[0] == "portable-clean-plan" else
                  portable_stage(argv[1], argv[2]) if argv[0] == "portable-stage" else
                  _portable_transaction(argv[0], argv[1], argv[2] if len(argv) == 3 else None)
                  if argv[0] in ("portable-apply", "portable-apply-status", "portable-apply-recover", "portable-apply-retry") else
                  portable_apply_preview(argv[1]) if argv[0] == "portable-apply-preview" else
                  portable_stage_status(argv[1]) if argv[0] == "portable-stage-status" else
                  stage(argv[1]) if argv[0] == "stage" else
                  stage_status(argv[1]) if argv[0] == "stage-status" else plan(argv[1]))
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except (Refused, backup.Refused, OSError, ValueError, TypeError) as exc:
        code = str(exc) if isinstance(exc, (Refused, backup.Refused)) else "IO_ERROR"
        print(json.dumps({"ok": False, "protocol": PROTOCOL, "error": code},
                         separators=(",", ":")))
        return 40


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
