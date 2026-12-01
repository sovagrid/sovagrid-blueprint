# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated restore records and transfer frames, separate from SSH transport."""

from __future__ import annotations

from typing import Protocol, TypedDict


class ArtifactMetadata(TypedDict):
    bytes: int
    sha256: str


class RestoreRequest(TypedDict):
    protocol: str
    operation_id: str
    archive_id: str
    runner_archive_sha256: str
    runner_manifest_sha256: str
    artifacts: dict[str, ArtifactMetadata]


class RestoreRecord(TypedDict):
    format: int
    target_id: str
    operation_id: str
    created_at: int
    folder: str
    runner_path: str
    request: RestoreRequest


class ReceivedArtifact(ArtifactMetadata):
    received: int
    complete: bool


class _TransferFields(TypedDict):
    request_sha256: str
    archive_id: str
    registered: bool
    max_chunk_bytes: int
    artifacts: dict[str, ReceivedArtifact]


class TransferState(_TransferFields, total=False):
    pending_chunk: object


class _OperationFields(TypedDict):
    phase: str
    backend_supported: bool
    target_ready: bool
    apply_available: bool
    blockers: list[str]


class RestoreReply(_OperationFields, total=False):
    registered: bool
    preview: object
    worker_active: bool
    retry_available: bool
    apply_review_sha256: object
    terminal_sha256: object


class RestoreStore(Protocol):
    """Persistence needed by the transfer controller; browsing belongs to the UI."""

    def save(self, value: RestoreRecord) -> None: ...
