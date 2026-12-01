# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Shared SSH installer interface for desktop and headless Web enrollment."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
import subprocess
from typing import IO, Protocol

from .ssh_route import ConnectionOptions


class ProcessOwner(Protocol):
    _process: subprocess.Popen[bytes] | None

    @property
    def _lock(self) -> AbstractContextManager[object]: ...


class InstallerTransport(ProcessOwner, Protocol):
    options: ConnectionOptions
    _popen: Callable[..., subprocess.Popen[bytes]]

    def cancel(self) -> None: ...

    def _session(self) -> AbstractContextManager[tuple[str, str]]: ...

    def _ssh(self, config: str, helper: str, command: str, *,
             input_file: IO[bytes] | int | None = None,
             privileged: bool = True) -> subprocess.Popen[bytes]: ...

    def _read_bounded(self, process: subprocess.Popen[bytes], *,
                      timeout: float, limit: int = 4096) -> bytes: ...
