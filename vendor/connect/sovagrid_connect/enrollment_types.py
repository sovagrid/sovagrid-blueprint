# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated public records exchanged by the Agent enrollment protocol."""

from __future__ import annotations

from typing import TypedDict


class AgentFeatures(TypedDict):
    commands: bool
    terminal: bool
    files: bool


class HubTrust(TypedDict):
    hub_host_key: str
    hub_ca_pem: str


class TargetIdentity(TypedDict):
    request_id: str
    enrollment_id: str
    server_id: str
    phase: str
    agent_token_sha256: str | None
    ssh_public_key: str | None
    ssh_key_fingerprint: str | None
    local_port: int | None


class Registration(TypedDict):
    id: str
    server_id: str
    name: str
    state: str
    revision: int
    created_at: int
    last_seen: int | None


class StageDescriptor(TypedDict):
    remote_dir: str
    sha256: str
    source_manifest_sha256: str
    helper_sha256: str
    stage_id: str


class FeatureIdentity(TypedDict):
    request_id: str
    enrollment_id: str
    server_id: str
    agent_token_sha256: str


class PlatformIdentity(TypedDict, total=False):
    ubuntu_version: str
    distribution: str
    version: str
    python_version: str
    systemd_version: str


class PreflightReply(PlatformIdentity):
    protocol: int
    ok: bool
    euid: int


class HelperRequest(TypedDict, total=False):
    protocol: int
    request_id: str
    enrollment_id: str
    server_id: str
    permission: str
    features: AgentFeatures
    expected: dict[str, str]
    agent_token_sha256: str
    hub_host: str
    hub_port: int
    local_port: int
    hub_host_key: str
    hub_ca_pem: str
    registration: Registration | None
    ssh_public_key: str
    ssh_key_fingerprint: str


class HelperReply(TypedDict, total=False):
    protocol: int
    ok: bool
    cas: dict[str, str]
    removed: bool
    revoked: bool
    cleanup_required: bool
    helper_v1: bool
    hub_host_key: str
    hub_ca_pem: str
    enrollment_id: str
    server_id: str
    username: str
    ssh_key_fingerprint: str | None
    authorized: bool
    target: TargetIdentity | None
    platform: PlatformIdentity
    services: dict[str, bool]
    tls_ready: bool
    identity: FeatureIdentity
    current: AgentFeatures
    expected: dict[str, str]
    source_manifest_sha256: str
    recovery_required: bool
    pending_features: AgentFeatures | None
    desired: AgentFeatures
    changed: bool
    applied: bool
    terminal_mode: str
