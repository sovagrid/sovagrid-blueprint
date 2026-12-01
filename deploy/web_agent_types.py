# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Static contracts for headless SSH credentials, transports and Web jobs."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Protocol, TypedDict

if TYPE_CHECKING:
    from deploy.web_agent_jobs import ControllerBinding
    from deploy.web_agent_target_ssh import PinnedTargetSSH
    from sovagrid_connect.core import ConnectionOptions
    from sovagrid_connect.enrollment_journal import EnrollmentJournal
    from sovagrid_connect.enrollment_records import EnrollmentRecord
    from sovagrid_connect.enrollment_types import AgentFeatures, PlatformIdentity
    from sovagrid_connect.remote_feature_types import TerminalPermission
    from sovagrid_connect.portable_restore import PortableArtifacts
    from sovagrid_connect.portable_restore_types import RestoreStore
    import subprocess


class Login(TypedDict):
    host: str
    port: int
    username: str
    fingerprint: str
    method: str
    password: str
    private_key: str
    passphrase: str
    host_key_blob: str


class PinnedEndpoint(TypedDict):
    host: str
    port: int
    username: str
    fingerprint: str
    method: str
    host_key_blob: str


class CredentialLike(Protocol):
    method: str
    password: str
    private_key: str
    passphrase: str
    def wipe(self) -> None: ...


class RouteCredentialLike(CredentialLike, Protocol):
    target_host_key_blob: str
    jump: Login | None
    hops: tuple[Login, ...]


class RouteArguments(TypedDict, total=False):
    jump: Login | None
    target_host_key_blob: str


class TransportFactory(Protocol):
    def __call__(self, *, host: str, port: int, username: str, fingerprint: str,
                 method: str, password: str = "", private_key: str = "", passphrase: str = "",
                 jump: Login | None = None, target_host_key_blob: str = "") -> PinnedTargetSSH: ...


class ControllerFactory(Protocol):
    def __call__(self, *, target_options: ConnectionOptions, fingerprint: str,
                 credential: CredentialLike, journal: EnrollmentJournal,
                 progress: Callable[[str], None]) -> ControllerBinding: ...


class JumpConnectionArguments(TypedDict, total=False):
    jump_host: str | None
    jump_port: int
    jump_user: str | None
    jump_host_key_alias: str | None


class RestoreRequired(TypedDict):
    approved_archive_sha256: str


class RestoreArguments(RestoreRequired, total=False):
    store: RestoreStore | None
    progress: Callable[[str], None] | None
    popen: Callable[..., subprocess.Popen[bytes]]
    artifacts_factory: Callable[..., PortableArtifacts]
    record_target_id: str | None


class JobReply(TypedDict, total=False):
    protocol: int
    request_id: str | None
    name: str
    phase: str
    revision: int
    created_at: int
    updated_at: int
    cleanup_required: bool
    server_id: str | None
    registration_state: str | None
    recoverable: bool
    hop_count: int
    hub_fingerprint: str
    platform: PlatformIdentity
    source_commits: dict[str, str]
    writes: bool
    activation_writes: bool
    removed: bool
    active: bool
    cancel_requested: bool


class ArchiveEntry(TypedDict):
    protocol: int
    sequence: int
    archived_at: int
    record: EnrollmentRecord
    record_sha256: str
    previous_sha256: str
    entry_sha256: str


class ArchiveAudit(TypedDict):
    records: int
    last_sha256: str


class FeatureReply(TypedDict, total=False):
    protocol: int
    scope: str
    host: str
    port: int
    host_key_fingerprint: str
    server_id: str
    kind: str
    jump_host: str
    jump_port: int
    jump_host_key_fingerprint: str
    current: AgentFeatures
    desired: AgentFeatures
    hub_enabled: bool
    hub_revision: int
    source_manifest_sha256: str
    permission: str
    terminal_access: TerminalPermission
    action: str
    can_apply: bool
    change_required: bool
    recovery_required: bool
    pending_features: AgentFeatures | None
    review_sha256: str | None
    temporary_writes: bool
    activation_writes: bool
    applied: bool
    changed: bool
    fresh_metric_verified: bool
    cleanup_required: bool


class ServicePayload(TypedDict, total=False):
    """Expected broker fields; endpoint validators still validate every received value."""
    host: str
    port: int
    username: str
    method: str
    fingerprint: str
    password: str
    private_key: str
    passphrase: str
    host_key_blob: str
    jump: Login
    hops: list[Login]
    name: str
    hub_host: str
    hub_port: int
    local_port: int
    request_id: str
    expected_revision: int
    server_id: str
    permission: object
    terminal_enabled: object
    features: object
    expected_review_sha256: object
    confirm: object
    source_id: str
    archive_id: str
    artifacts: object
    operation_id: str
    part: str
    offset: int
    length: int
    sha256: str
    source: object
    apply_review_sha256: object
    terminal_sha256: object
    listen_port: object
    subnet: object
    route_mode: object
    expected_state: object
    expected: object
    maintenance: object


class TargetArguments(TypedDict):
    host: str
    port: int
    username: str
    fingerprint: str
    method: str
    password: str
    private_key: str
    passphrase: str
    target_host_key_blob: str


class FeatureSelection(TypedDict, total=False):
    permission: object
    terminal_enabled: object
    features: object


class JobArguments(TypedDict):
    target_options: ConnectionOptions
    reviewed_fingerprint: str
    credential: CredentialLike
    session_token: str


class RestoreRoute(TypedDict):
    options: ConnectionOptions
    fingerprint: str
    credential: RouteCredentialLike
    authorize: Callable[[], None]


class SourceArguments(TypedDict, total=False):
    maintenance: bool
    recheck_admin: Callable[[], None]
