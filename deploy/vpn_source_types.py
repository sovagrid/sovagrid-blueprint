# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""States persisted by the VPN source transaction and its maintenance helper."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import subprocess
from typing import Literal, Protocol, TypedDict


class BinaryRunner(Protocol):
    def __call__(self, args: Sequence[str], *, check: bool, capture_output: bool,
                 timeout: float, env: Mapping[str, str]) -> subprocess.CompletedProcess[bytes]: ...


class SourceFields(TypedDict):
    protocol: int
    source_manifest_sha256: str
    source_files: dict[str, str]
    package_files: dict[str, str]


class ActiveSourceState(SourceFields):
    phase: Literal['active']
    garbage_stage: str | None


class PendingSourceState(SourceFields):
    phase: Literal['pending']
    stage: str
    previous: ActiveSourceState | None


SourceState = ActiveSourceState | PendingSourceState
SourceHashKey = Literal['source_files', 'package_files']


class SourceExpected(TypedDict):
    source_manifest_sha256: str
    candidate_sha256: str
    installed_sha256: str
    state_sha256: str


class SourcePreviewFields(TypedDict):
    protocol: int
    change: str
    source_manifest_sha256: str
    candidate_sha256: str
    installed_sha256: str
    state_sha256: str
    cleanup_required: bool
    expected: SourceExpected


class SourcePreview(SourcePreviewFields, total=False):
    maintenance_required: bool


class SourceApplied(TypedDict):
    protocol: int
    installed: bool
    changed: bool
    source_manifest_sha256: str
    candidate_sha256: str
    cleanup_required: bool


class SourceRecovery(TypedDict):
    protocol: int
    recovered: bool


class EncodedFile(TypedDict):
    data: str
    mode: int


class MaintenanceUnit(TypedDict):
    active: bool
    enablement: str


class MaintenanceSnapshot(TypedDict):
    old_files: dict[str, EncodedFile]
    new_files: dict[str, EncodedFile]
    units: dict[str, MaintenanceUnit]
    dropin_dirs: dict[str, bool]
    protected_sha256: str


class MaintenanceState(TypedDict):
    protocol: int
    phase: str
    snapshot: MaintenanceSnapshot
    pending: PendingSourceState


class ProtectedFile(TypedDict, total=False):
    sha256: str
    symlink_sha256: str
    mode: int
    uid: int
    gid: int
