# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Private import journals and public Web restore projections.

The Web bridge reuses the native Connect record; it never journals credentials.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, TypedDict

if TYPE_CHECKING:
    from deploy.portable_restore_types import ArtifactMeta, PendingChunk, PublicPart
    from deploy.web_agent_types import CredentialLike
    from sovagrid_connect.core import ConnectionOptions
    from sovagrid_connect.portable_restore_types import RestoreRecord


class ImportFile(TypedDict):
    received: int
    inode: list[int] | None


class ImportState(TypedDict):
    protocol: str
    source_id: str
    archive_id: str
    artifacts: dict[str, ArtifactMeta]
    files: dict[str, ImportFile]
    chunks: list[PendingChunk]
    pending: PendingChunk | None


class ImportStatus(TypedDict):
    protocol: str
    source_id: str
    archive_id: str
    max_chunk_bytes: int
    pending_chunk: PendingChunk | None
    complete: bool
    artifacts: dict[str, PublicPart]


class RouteEndpoint(TypedDict):
    host: str
    port: int
    username: str
    fingerprint: str


class RouteRecord(RouteEndpoint, total=False):
    jump: RouteEndpoint


class SourceSelection(TypedDict):
    kind: str
    id: str


class TargetPreview(TypedDict, total=False):
    target_free_bytes: int
    required_free_bytes: int
    target_empty: bool
    policy: dict[str, str | bool]


class TargetPhase(TypedDict):
    phase: str


class PublicTarget(TargetPhase, total=False):
    protocol: str
    operation_id: str
    archive_id: str
    request_sha256: str
    registered: bool
    backend_supported: bool
    target_ready: bool
    apply_available: bool
    blockers: list[str]
    apply_review_sha256: str | None
    worker_active: bool
    retry_available: bool
    retry_in_progress: bool
    terminal_sha256: str | None
    error: str | None
    preview: TargetPreview


class ControlRequest(TypedDict):
    action: str
    # The legacy envelope retains both fields; only the selected action
    # validates and consumes its own digest. The other value stays opaque.
    apply_review_sha256: object
    terminal_sha256: object


class JobState(TypedDict):
    protocol: str
    operation_id: str
    route: RouteRecord
    source: SourceSelection
    phase: str
    target: PublicTarget | None
    error: str | None
    progress: str
    control: ControlRequest | None
    record: RestoreRecord


class JobStatus(TypedDict):
    protocol: str
    operation_id: str
    source: SourceSelection
    created_at: int
    archive_id: str
    route: RouteRecord
    phase: str
    worker_active: bool
    progress: str
    target: PublicTarget | None
    error: str | None
    expected_revision: str


class JobList(TypedDict):
    protocol: str
    operations: list[JobStatus]


class ControlRequired(TypedDict):
    options: ConnectionOptions
    fingerprint: str
    credential: CredentialLike
    authorize: Callable[[], None]


class ControlArguments(ControlRequired, total=False):
    expected_revision: object
    apply_review_sha256: object
    terminal_sha256: object
