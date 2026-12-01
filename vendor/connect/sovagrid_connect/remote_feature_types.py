# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated Hub policies and recoverable feature-operation records."""

from __future__ import annotations

from typing import TypedDict

from .enrollment_records import BundleReference, ConnectionRecord
from .enrollment_types import AgentFeatures, FeatureIdentity, PreflightReply, StageDescriptor


class ServerChoice(TypedDict):
    id: str
    name: str


class _ManagementIdentity(TypedDict):
    server_id: str
    enrollment_id: str
    agent_token_sha256: str
    revision: int


class ManagementPolicy(_ManagementIdentity):
    enabled: bool


class TerminalPermission(TypedDict):
    enabled: bool
    mode: str


class AgentPermissions(_ManagementIdentity):
    commands_enabled: bool
    terminal_access: TerminalPermission


class FeatureDetails(TypedDict):
    protocol: int
    request_id: str
    server_id: str
    hub_connection: ConnectionRecord
    target_connection: ConnectionRecord
    bundle: BundleReference
    stage: StageDescriptor | None
    identity: FeatureIdentity | None
    features: AgentFeatures | None
    phase: str
    hub_revision: int | None
    recovery_intent: bool


class FeatureRecord(FeatureDetails):
    revision: int
    created_at: int
    updated_at: int


class ManagementSummary(TypedDict):
    enabled: bool
    revision: int


class _FeatureReview(TypedDict):
    server_id: str
    name: str
    current: AgentFeatures
    desired: AgentFeatures
    hub: ManagementSummary
    identity: FeatureIdentity
    bundle: BundleReference
    source_commits: dict[str, str]
    platform: PreflightReply
    change_required: bool
    recovery_required: bool


class FeatureReview(_FeatureReview, total=False):
    applied: bool
    fresh_metric_verified: bool
    cleanup_required: bool
