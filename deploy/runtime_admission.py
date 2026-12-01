#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""One flock shared by actual Hub/SSH work and the automatic updater.

Login credentials do not own this lock. The updater may ignore their expiry
only when both running services prove they use the same immutable bind mount.
Older installations retain the conservative session check for one upgrade.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from collections.abc import Iterator, Mapping
from typing import cast


LOCK = Path("/var/lib/sovagrid/.runtime-admission.lock")
MOUNT = "/run/sovagrid-runtime-admission.lock"
ENVIRONMENT = "SOVAGRID_RUNTIME_ADMISSION_LOCK=" + MOUNT
LABEL = "org.sovagrid.runtime-admission"
PROTOCOL = "flock-v1"


def checked(info: os.stat_result, *, uid: int = 0, gid: int = 0) -> None:
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o444)):
        raise ValueError("UNSAFE_RUNTIME_ADMISSION")


def prepare(target: Path = LOCK, *, uid: int = 0, gid: int = 0) -> None:
    """Create once, preserving any existing inode and refusing unsafe entries."""
    parent = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        directory = os.fstat(parent)
        if (directory.st_uid != uid or directory.st_gid != gid or directory.st_mode & 0o022):
            raise ValueError("UNSAFE_RUNTIME_DIRECTORY")
        created = False
        try:
            descriptor = os.open(target.name, os.O_RDONLY | os.O_CREAT | os.O_EXCL |
                                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o444, dir_fd=parent)
            created = True
        except FileExistsError:
            descriptor = os.open(target.name, os.O_RDONLY | os.O_NONBLOCK |
                                 os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            if created:
                # The caller's restrictive umask must not remove container read access.
                os.fchmod(descriptor, 0o444)
            info = os.fstat(descriptor)
            checked(info, uid=uid, gid=gid)
            observed = os.stat(target.name, dir_fd=parent, follow_symlinks=False)
            if (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino):
                raise ValueError("RUNTIME_ADMISSION_CHANGED")
            if created:
                os.fsync(descriptor)
                os.fsync(parent)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def inspect(kind: str, identifier: str) -> dict[str, object]:
    result = subprocess.run(["docker", kind, "inspect", identifier], capture_output=True,
                            text=True, timeout=15, check=True)
    value = json.loads(result.stdout)
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ValueError("INVALID_RUNTIME_CONTAINER")
    return cast(dict[str, object], value[0])


def mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("INVALID_RUNTIME_CONTAINER")
    return cast(dict[str, object], value)


def health(service: str, identifier: str) -> None:
    if service == "hub":
        args = ["python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3).read(4097).decode())"]
    else:
        args = ["node", "-e", "fetch('http://127.0.0.1:8768/healthz',{signal:AbortSignal.timeout(3000)}).then(async r=>{if(!r.ok)process.exit(1);console.log(await r.text())}).catch(()=>process.exit(1))"]
    result = subprocess.run(["docker", "exec", identifier, *args], capture_output=True,
                            text=True, check=True, timeout=10)
    if len(result.stdout) > 4096:
        raise ValueError("INVALID_RUNTIME_HEALTH")
    value = mapping(json.loads(result.stdout))
    if value.get("ok") is not True or value.get("runtime_admission") != PROTOCOL:
        raise ValueError("RUNTIME_ADMISSION_UNAVAILABLE")


def container_lock(pid: int) -> os.stat_result:
    # Docker's Source records a pathname, not the inode pinned by a live bind.
    # A replaced host file must never be mistaken for the container's lock.
    return Path("/proc", str(pid), "root", MOUNT.lstrip("/")).stat()


def same_mount(state: dict[str, object], identity: os.stat_result) -> None:
    observed = container_lock(cast(int, state["Pid"]))
    checked(observed)
    if (observed.st_dev, observed.st_ino) != (identity.st_dev, identity.st_ino):
        raise ValueError("RUNTIME_MOUNT_CHANGED")


class RuntimeFence:
    def __init__(self, target: Path, descriptor: int) -> None:
        self.target = target
        self.descriptor = descriptor
        self.identity = os.fstat(descriptor)

    def assert_held(self) -> None:
        opened, observed = os.fstat(self.descriptor), self.target.lstat()
        checked(opened)
        checked(observed)
        if ((opened.st_dev, opened.st_ino) != (self.identity.st_dev, self.identity.st_ino) or
                (observed.st_dev, observed.st_ino) != (opened.st_dev, opened.st_ino)):
            raise ValueError("RUNTIME_ADMISSION_CHANGED")


@contextlib.contextmanager
def exclusive(target: Path, images: Mapping[str, str]) -> Iterator[RuntimeFence | None]:
    services = {name: image for name, image in images.items() if name in ("hub", "ssh-gateway")}
    if "hub" not in services:
        raise ValueError("RUNTIME_HUB_MISSING")
    containers: dict[str, dict[str, object]] = {}
    supported = []
    for service, image in services.items():
        item = inspect("container", "sovagrid-" + service + "-1")
        config = mapping(inspect("image", image).get("Config"))
        labels = config.get("Labels") or {}
        supported.append(mapping(labels).get(LABEL) == PROTOCOL)
        if item.get("Image") != image:
            raise ValueError("RUNTIME_IMAGE_CHANGED")
        containers[service] = item
    if not all(supported):
        yield None
        return
    descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        fence = RuntimeFence(target, descriptor)
        fence.assert_held()
        for service, item in containers.items():
            config = mapping(item.get("Config"))
            environment = config.get("Env")
            state = mapping(item.get("State"))
            mounts = item.get("Mounts")
            if (not isinstance(environment, list) or environment.count(ENVIRONMENT) != 1 or
                    sum(isinstance(entry, str) and entry.startswith("SOVAGRID_RUNTIME_ADMISSION_LOCK=")
                        for entry in environment) != 1 or
                    state.get("Running") is not True or type(state.get("Pid")) is not int or
                    cast(int, state["Pid"]) <= 1 or not isinstance(mounts, list)):
                raise ValueError("INVALID_RUNTIME_CONTAINER")
            selected = [mapping(entry) for entry in mounts if mapping(entry).get("Destination") == MOUNT]
            if (len(selected) != 1 or selected[0].get("Type") != "bind" or
                    selected[0].get("Source") != str(target) or selected[0].get("RW") is not False):
                raise ValueError("INVALID_RUNTIME_MOUNT")
            same_mount(state, fence.identity)
            health(service, str(item["Id"]))
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fence.assert_held()
        # Health probes are outside the reservation. Verify the same processes
        # still run after admission closes, before trusting their idle proof.
        for service, previous in containers.items():
            current = inspect("container", str(previous["Id"]))
            state = mapping(current.get("State"))
            if (current.get("Image") != services[service] or state.get("Running") is not True or
                    state.get("Pid") != mapping(previous["State"]).get("Pid")):
                raise ValueError("RUNTIME_PROCESS_CHANGED")
            same_mount(state, fence.identity)
        yield fence
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    try:
        if sys.argv[1:] != ["prepare"] or os.geteuid() != 0:
            raise ValueError("INVALID_REQUEST")
        prepare()
    except (OSError, ValueError):
        raise SystemExit("SovaGrid: runtime admission lock is missing or unsafe")
