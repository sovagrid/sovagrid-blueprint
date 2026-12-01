# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Records shared by local and SSH removal, without runtime dependencies."""

from __future__ import annotations

from typing import TypedDict

from deploy.remote_agent_types import EnrollmentState


class AgentReference(TypedDict):
    enrollment_id: str
    server_id: str


class AgentIdentity(AgentReference):
    ssh_key_fingerprint: str


class RemovalRequest(AgentIdentity, total=False):
    expected_revision: str


class RemovalReply(AgentReference):
    state: str
    revision: str


class RemovalOperationFields(TypedDict):
    step: str
    revision: str
    fingerprint: str


class RemovalOperation(RemovalOperationFields, total=False):
    features: str


class RemovalState(EnrollmentState, total=False):
    uninstallation: RemovalOperation


class SSHUser(TypedDict):
    user: int
    group: int
    extra_groups: list[int]
    env: dict[str, str]
