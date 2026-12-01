# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated Web-to-target VPN records, separate from the SSH transport."""

from __future__ import annotations

from typing import TypedDict

from sovagrid_connect.enrollment_types import StageDescriptor


class TargetIdentityFields(TypedDict):
    host: str
    port: int
    username: str
    fingerprint: str


class TargetIdentity(TargetIdentityFields, total=False):
    jump: TargetIdentityFields


class SourceStageRecord(TypedDict):
    protocol: int
    identity: TargetIdentity
    stage: StageDescriptor


class SourceExpected(TypedDict):
    source_manifest_sha256: str
    candidate_sha256: str
    installed_sha256: str
    state_sha256: str


class EnteredTargetFields(TypedDict, total=False):
    protocol: int
    scope: str
    host: str
    port: int
    host_key_fingerprint: str
    jump_host: str | None
    jump_port: int
    jump_host_key_fingerprint: str


class SourceReply(EnteredTargetFields, total=False):
    change: str
    source_manifest_sha256: str
    candidate_sha256: str
    installed_sha256: str
    state_sha256: str
    cleanup_required: bool
    expected: SourceExpected
    maintenance_required: bool
    installed: bool
    changed: bool
    recovered: bool
    temporary_writes: bool
    activation_writes: bool


class WireguardExpected(TypedDict):
    state_revision: str
    source_revision: str


class WireguardReply(EnteredTargetFields, total=False):
    schema_version: int
    action: str
    writes: bool
    can_apply: bool
    reason: str
    installed_current: bool
    socket_active: bool
    service_active: bool
    socket_enabled: bool
    pending_recovery: bool
    inventory_timer_active: bool
    inventory_timer_enabled: bool
    inventory_snapshot_present: bool
    apparmor_profile_present: bool
    requires_service_restart: bool
    state_revision: str
    source_revision: str
    missing_dependencies: list[str]
    vpn_interface_changed: bool
    changed: bool


class AmneziaReply(EnteredTargetFields, total=False):
    schema_version: int
    action: str
    writes: bool
    target: str
    container: str
    can_apply: bool
    reason: str
    listen_port: int
    subnet: str
    route_mode: str
    image_digest: str
    image_cached: bool
    state_revision: str
    installed: bool
    changed: bool
    container_id: str
    image_id: str
    recovery_required: bool
