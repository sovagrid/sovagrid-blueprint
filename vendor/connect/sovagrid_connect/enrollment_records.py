# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Nonsecret records persisted while an Agent enrollment is in progress."""

from __future__ import annotations

from typing import TypedDict

from .enrollment_types import HubTrust, PlatformIdentity, Registration, StageDescriptor, TargetIdentity


class ConnectionRecord(TypedDict):
    host: str
    user: str
    port: int
    jump_host: str | None
    jump_user: str | None
    jump_port: int
    identity: str | None
    jump_identity: str | None
    host_key_alias: str | None
    jump_host_key_alias: str | None
    local_port: int
    remote_port: int


class BundleReference(TypedDict):
    path: str
    sha256: str


class HubEndpoint(TypedDict):
    host: str
    port: int
    local_port: int


class EnrollmentCAS(TypedDict):
    hub: dict[str, str] | None
    target: dict[str, str] | None


class EnrollmentDetails(TypedDict):
    protocol: int
    request_id: str
    name: str
    phase: str
    hub_connection: ConnectionRecord
    target_connection: ConnectionRecord
    hub_endpoint: HubEndpoint
    bundle: BundleReference
    target: TargetIdentity | None
    registration: Registration | None
    hub_trust: HubTrust | None
    hub_authorized: bool
    cleanup_required: bool
    cas: EnrollmentCAS
    stage: StageDescriptor | None


class EnrollmentRecord(EnrollmentDetails):
    revision: int
    created_at: int
    updated_at: int


class EnrollmentReview(TypedDict):
    record: EnrollmentRecord
    platform: PlatformIdentity
    source_commits: dict[str, str]
    hub_fingerprint: str


class EnrollmentCleanup(TypedDict, total=False):
    removed: bool
    active: bool
    record: EnrollmentRecord
