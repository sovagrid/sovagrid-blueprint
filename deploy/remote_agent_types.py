# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Enrollment helper records; imported only by static analysis on target hosts."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, TypedDict

if TYPE_CHECKING:
    from sovagrid_connect.enrollment_types import AgentFeatures, FeatureIdentity, HelperRequest, HelperReply


class BundleComponent(TypedDict):
    commit: str
    file_count: int


class BundleManifest(TypedDict):
    format: int
    components: dict[str, BundleComponent]
    sha256: dict[str, str]


class Identity(TypedDict):
    request_id: str
    enrollment_id: str
    server_id: str


class Transport(TypedDict):
    hub_host: str
    hub_port: int
    local_port: int
    hub_host_key: str
    hub_ca_pem: str


class WriteIntent(TypedDict):
    old: str | None
    new: str
    mode: int
    gid: int | None


class FileMetadata(TypedDict):
    mode: int
    gid: int


class AccountFields(TypedDict):
    uid: int | None
    gid: int | None
    home: str
    comment: str


class Account(AccountFields, total=False):
    requested_uid: int


class Group(TypedDict):
    name: str
    gid: int


class HubEnrollment(TypedDict):
    enrollment_id: str
    server_id: str
    username: str
    ssh_public_key: str
    ssh_key_fingerprint: str
    revoked: bool


class EnrollmentState(TypedDict, total=False):
    protocol: int
    kind: str
    identity: Identity
    phase: str
    created_at: int
    source_manifest_sha256: str
    source_files: dict[str, str]
    owned_files: dict[str, str]
    owned_directories: dict[str, int]
    pending_writes: dict[str, WriteIntent]
    file_metadata: dict[str, FileMetadata]
    accounts: dict[str, Account]
    agent_token_sha256: str | None
    ssh_public_key: str | None
    ssh_key_fingerprint: str | None
    local_port: int | None
    transport: Transport | None
    keygen_outputs: dict[str, str]
    key_generation_started: bool
    cleanup_started: bool
    removed: bool
    enrollments: dict[str, HubEnrollment]
    group: Group | None


class FeatureHelper(Protocol):
    def dispatch(self, action: str, value: HelperRequest) -> HelperReply: ...


class FeatureFailure(Exception):
    code: str


class AgentConfigFields(TypedDict):
    hub_url: str
    server_id: str
    token_file: str
    ca_file: str
    interval_seconds: int | float
    allow_remote_commands: bool
    allow_interactive_terminal: bool
    allow_file_manager: bool
    allow_systemd_journal: bool
    journal_units: list[str]
    file_roots: dict[str, str]


class AgentConfig(AgentConfigFields, total=False):
    terminal_permission_mode: str


class DataPublication(TypedDict):
    staging: str
    dev: int
    ino: int


class DataDirectory(TypedDict):
    uid: int
    gid: int
    mode: int
    ready: bool
    publication: DataPublication


class ShellAccount(TypedDict):
    uid: int
    gid: int
    comment: str
    group_started: bool
    user_started: bool


class FeatureWriteIntent(TypedDict):
    old: str | None
    new: str


class FeatureState(TypedDict, total=False):
    protocol: int
    kind: str
    identity: FeatureIdentity
    phase: str
    owned_files: dict[str, str]
    pending_writes: dict[str, FeatureWriteIntent]
    data_directories: dict[str, DataDirectory]
    shell_account: ShellAccount | None
    pending_features: AgentFeatures | None
    config_base: AgentConfig | None
    config_old_sha256: str | None


class DirectorySnapshot(TypedDict):
    uid: int
    gid: int
    mode: int
    dev: int
    ino: int
    location: str


class NativeFunction(Protocol):
    argtypes: list[object]
    restype: object
    def __call__(self, *args: object) -> int: ...
