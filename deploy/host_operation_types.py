# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated host-backup journals and their public status projection."""
from __future__ import annotations

from typing import TYPE_CHECKING, Literal, TypedDict

if TYPE_CHECKING:
    from deploy.host_backup import ArchiveSummary
    from deploy.host_image_export import InstalledImage, PortableReceipt, UnitState


HostOperationPhase = Literal['accepted', 'stopping', 'archiving', 'restarting', 'complete',
    'recovery_requested', 'recovered', 'failed', 'recovery_required']


class HostOperationFields(TypedDict):
    protocol: str
    request_id: str
    phase: HostOperationPhase
    created_at: str
    updated_at: str
    expected_manifest_sha256: str
    layout: str
    active_units: list[str]
    running_containers: list[str]
    container_ids: dict[str, str]
    unit_hashes: dict[str, str]
    archive_id: str
    archive: ArchiveSummary | None
    error: str | None


class HostOperationRecord(HostOperationFields, total=False):
    portable_images: dict[str, InstalledImage]
    image_receipt: PortableReceipt | None
    unit_states: dict[str, UnitState]


class PublicOperationFields(TypedDict):
    ok: bool
    protocol: str
    request_id: str
    phase: HostOperationPhase
    archive: ArchiveSummary | None
    error: str | None
    created_at: str


class PublicOperation(PublicOperationFields, total=False):
    image_receipt: PortableReceipt | None


class OperationList(TypedDict):
    ok: bool
    protocol: str
    operations: list[PublicOperation]


class ExportOptions(TypedDict, total=False):
    expected_installed: dict[str, InstalledImage]
    expected_unit_hashes: dict[str, str]
