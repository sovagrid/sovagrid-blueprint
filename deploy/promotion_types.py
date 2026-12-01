# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Preserved external Agent baselines and local Hub promotion results."""

from typing import TypedDict


class FileStamp(TypedDict):
    sha256: str
    uid: int
    gid: int
    mode: int


class AgentData(TypedDict):
    uid: int
    gid: int
    mode: int


class ExternalSnapshot(TypedDict):
    protocol: int
    files: dict[str, FileStamp]
    agent_data: AgentData
    units: dict[str, bool]


class PromotionReply(TypedDict, total=False):
    protocol: int
    phase: str
    external_agent_preserved: bool
    baseline_sha256: str | None
    pinned_manifest_sha256: str | None
    source_manifest_sha256: str | None
    local_server_id: str | None
    reason_code: str | None
    prepared: bool
    activated: bool
    local_commands: bool


class ServerMetric(TypedDict, total=False):
    id: str
    online: bool
    last_seen: int | None


class LocalAPIReply(TypedDict, total=False):
    token: str
    id: str
    agent_token: str
    servers: list[ServerMetric]
    remote_commands_enabled: bool
