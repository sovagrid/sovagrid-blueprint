# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated receipts used to transfer a portable host backup."""

from __future__ import annotations

from typing import TypedDict


class UnitSnapshot(TypedDict):
    active: bool
    enablement: str
    sha256: str


class _PortableReceipt(TypedDict):
    protocol: str
    host_archive_id: str
    host_archive_sha256: str
    source_manifest_sha256: str
    images_sha256: str
    images: dict[str, str]
    container_ids: dict[str, str]
    exported_configs: dict[str, str]
    rootfs_sha256: dict[str, str]
    active_units: list[str]
    unit_hashes: dict[str, str]


class PortableReceipt(_PortableReceipt, total=False):
    unit_states: dict[str, UnitSnapshot]
