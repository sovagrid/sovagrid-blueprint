# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Hub-only update journal, independent of the external Agent journal."""

from __future__ import annotations

from typing import TYPE_CHECKING, TypedDict

if TYPE_CHECKING:
    from deploy.remote_update_worker import GatewayBefore, UnitState


class ExternalUnitState(TypedDict):
    active: bool
    enabled: bool
    pid: int


class HubUpdateFields(TypedDict):
    phase: str
    old_manifest: str
    candidate: str
    images: dict[str, str]
    units: dict[str, UnitState]
    baseline_sha256: str
    local_server_id: str
    local_record_sha256: str
    local_config_sha256: str
    external_runtime: dict[str, ExternalUnitState]


class HubUpdateState(HubUpdateFields, total=False):
    snapshot_layout: str
    gateway_before: GatewayBefore
    errors: list[str]
