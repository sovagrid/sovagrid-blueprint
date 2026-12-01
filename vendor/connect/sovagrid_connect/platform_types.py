# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exact POSIX capabilities used after the existing platform branches.

These are views of the original modules, without adapters or fallback behavior.
Static conformance on Linux and macOS checks the signatures that Windows stubs
omit. Callers must retain their Windows/POSIX selection before using a view.
"""

from __future__ import annotations

import os
import signal
import sys
from typing import TYPE_CHECKING, Protocol, cast


class PosixIdentity(Protocol):
    def getuid(self) -> int: ...


class PosixFiles(PosixIdentity, Protocol):
    @property
    def O_DIRECTORY(self) -> int: ...

    @property
    def O_NOFOLLOW(self) -> int: ...

    def fchmod(self, fd: int, mode: int) -> None: ...


class PosixProcesses(Protocol):
    def killpg(self, pgid: int, signal: int) -> None: ...


class PosixSignals(Protocol):
    @property
    def SIGKILL(self) -> int: ...


class PosixLocks(Protocol):
    @property
    def LOCK_EX(self) -> int: ...

    @property
    def LOCK_NB(self) -> int: ...

    def flock(self, fd: int, operation: int) -> None: ...


posix_identity = cast(PosixIdentity, os)
posix_files = cast(PosixFiles, os)
posix_processes = cast(PosixProcesses, os)
posix_signals = cast(PosixSignals, signal)

if TYPE_CHECKING and sys.platform != "win32":
    import fcntl

    _identity: PosixIdentity = os
    _files: PosixFiles = os
    _processes: PosixProcesses = os
    _signals: PosixSignals = signal
    _locks: PosixLocks = fcntl
