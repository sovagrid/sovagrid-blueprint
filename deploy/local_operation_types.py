# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Local Agent settings and the public results of reviewed changes."""

from typing import TypedDict


class LocalRecord(TypedDict):
    protocol: int
    server_id: str
    token_sha256: str
    commands: bool


class LocalOperations(TypedDict):
    protocol: int
    terminal: bool
    files: bool


class PendingOperations(TypedDict):
    protocol: int
    previous: LocalOperations
    target: LocalOperations


class OperationsReply(TypedDict, total=False):
    protocol: int
    phase: str
    current: LocalOperations
    requested: LocalOperations
    external_agent_preserved: bool | None
    state_revision: str | None
    local_server_id: str


class InventoryPending(TypedDict):
    protocol: int
    previous: bool
    target: bool
    manifest_sha256: str


class InventoryHealth(TypedDict):
    collector_active: bool
    snapshot_fresh: bool


class InventoryReply(TypedDict, total=False):
    protocol: int
    phase: str
    enabled: bool
    manifest_sha256: str
    local_server_id: str
    external_agent_preserved: bool
    state_revision: str | None
    collector_active: bool
    snapshot_fresh: bool
    previous_enabled: bool
    requested_enabled: bool
