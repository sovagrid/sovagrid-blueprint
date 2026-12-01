# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Closed records shared by the standalone portable-restore adapters.

Adapters import these only for checking, preserving their isolated -I loaders.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, TypedDict
from collections.abc import Mapping

if TYPE_CHECKING:
    from deploy.host_backup import ArchiveSummary
    from deploy.host_image_export import ImagePlatform, UnitState
    from deploy.public_web import PublicConfig


class ImageDesired(TypedDict):
    config: str
    rootfs_sha256: str
    platform: ImagePlatform
    runtime_ids: list[str]


class UserIdentity(TypedDict):
    uid: int
    gid: int


class IdentityPlan(TypedDict):
    groups: dict[str, int]
    users: dict[str, UserIdentity]


class Desired(TypedDict, total=False):
    uid: int
    gid: int
    shadow: str
    sha256: str
    services: dict[str, ImageDesired] | list[str]
    images: dict[str, ImageDesired]
    state: str
    active: bool
    unit_hashes: dict[str, str]
    policy: str


class ResourceEntryFields(TypedDict):
    kind: str
    uid: int
    gid: int
    mode: int
    mtime: int


class ResourceEntry(ResourceEntryFields, total=False):
    size: int
    sha256: str
    source: str


class Resource(TypedDict):
    target: str
    shadow: str
    sha256: str
    entries: dict[str, ResourceEntry]


class ResourcePlan(TypedDict):
    protocol: str
    id: str
    layout: str
    identities: IdentityPlan
    resources: list[Resource]
    parents: list[str]
    unit_states: dict[str, UnitState]
    runtime_absent_paths: list[str]
    before_compose: list[str]
    after_compose: list[str]
    timers: list[str]
    public_config: PublicConfig | None
    compose_services: list[str]
    images: dict[str, ImageDesired]
    bindings: dict[str, str]


class TreeProof(TypedDict):
    device: int
    inode: int
    sha256: str
    entries: int
    bytes: int


class FileProof(TypedDict):
    device: int
    inode: int
    size: int
    sha256: str
    mtime_ns: int
    uid: int
    gid: int
    mode: int


class EnablementLink(TypedDict):
    target: str
    present: bool
    parent: list[int]


class Proof(TypedDict, total=False):
    parent: list[int]
    resource: TreeProof
    absent: bool
    marker: str
    services: dict[str, ImageDesired]
    preexisting_ids: list[str]
    inactive: bool
    sha256: str
    links: list[EnablementLink]
    nonce: str
    at: int
    original: dict[str, FileProof]
    hub: list[int]
    hub_times: list[int]
    unit_hashes: dict[str, str]
    config_sha256: str
    config_hashes: dict[str, str]
    labels: dict[str, str]
    runtime_images: dict[str, str]
    image_content_sha256: str


class StepFields(TypedDict):
    kind: str
    resource: str
    desired: Desired


class Step(StepFields, total=False):
    index: int
    state: str
    proof: Proof | None


class Transaction(TypedDict):
    protocol: str
    id: str
    bindings: dict[str, str]
    layout: str
    phase: str
    generation: int
    steps: list[Step]
    error: str | None


class ApplyStatus(TypedDict):
    ok: bool
    protocol: str
    id: str
    phase: str
    restored: bool
    apply_review_sha256: str
    steps_total: int
    steps_done: int
    steps_reverted: int
    error: str | None
    apply_available: bool
    retry_available: bool
    terminal_sha256: str | None


class ApplyPreview(TypedDict, total=False):
    verified: bool
    staged: bool
    target_review_sha256: str
    active_units: list[str]
    target_empty: bool
    target_conflicts: int
    target_unsafe_paths: int
    target_identity_conflicts: int
    target_docker_conflicts: int | None
    target_ports_in_use: int | None
    target_vpn_ports_in_use: int | None
    target_free_bytes: int
    required_free_bytes: int
    ok: bool
    protocol: str
    id: str
    apply_review_sha256: str
    stage_review_sha256: str
    target_ready: bool
    apply_available: bool
    backend_supported: bool
    resource_manifest_sha256: str | None
    attempt_revision: str | None
    policy: dict[str, str | bool]
    blockers: list[str]


class QueueOutcome(TypedDict):
    counts: dict[str, int]
    journal_mode: str


class QueueReceipt(QueueOutcome):
    intent: Proof
    output: FileProof


class ContainerRecord(TypedDict):
    id: str
    image: str
    labels: dict[str, str]
    running: bool
    health: str | None


class ArtifactMeta(TypedDict):
    bytes: int
    sha256: str


class RunnerMetadata(TypedDict):
    protocol: str
    operation_id: str
    runner_bytes: int
    runner_archive_sha256: str
    runner_manifest_sha256: str
    dependencies_ready: bool


class TransferRequest(TypedDict):
    protocol: str
    operation_id: str
    archive_id: str
    runner_manifest_sha256: str
    runner_archive_sha256: str
    artifacts: dict[str, ArtifactMeta]


class TransferChunk(TypedDict):
    offset: int
    length: int
    sha256: str


class PendingChunk(TransferChunk):
    part: str


class TransferIntent(PendingChunk):
    inode: list[int] | None


class PartState(TypedDict):
    received: int
    chunks: list[TransferChunk]
    fingerprint: list[int] | None
    complete: bool


class Publication(TypedDict):
    inode: list[int] | None
    parent: list[int]
    published: bool


class Registration(TypedDict):
    parts: dict[str, Publication | None]
    image_folder: list[int] | None


class UploadState(TypedDict):
    protocol: str
    operation_id: str
    request_sha256: str
    registered: bool
    intent: TransferIntent | None
    registration: Registration | None
    parts: dict[str, PartState]


class PublicPart(ArtifactMeta):
    received: int
    complete: bool


class ReceiverStatus(TypedDict):
    ok: bool
    protocol: str
    operation_id: str
    archive_id: str
    request_sha256: str
    registered: bool
    max_chunk_bytes: int
    pending_chunk: PendingChunk | None
    artifacts: dict[str, PublicPart]


class HistoryProof(TypedDict):
    device: int
    inode: int
    bytes: int
    sha256: str


class HistoryFile(TypedDict):
    kind: str
    source: str
    destination: str
    proof: HistoryProof


class RetryRecord(TypedDict):
    protocol: str
    id: str
    terminal_sha256: str
    nonce: str
    phase: str
    files: list[HistoryFile]


class RetryStatus(TypedDict):
    phase: str
    terminal_sha256: str
    history_id: str


class RetryReply(TypedDict):
    ok: bool
    protocol: str
    id: str
    retry_ready: bool
    terminal_sha256: str
    history_id: str
    requires_fresh_preview: bool


class TargetControl(TypedDict):
    protocol: str
    operation_id: str
    request_sha256: str
    action: str
    worker_nonce: str
    unit: str
    phase: str
    apply_review_sha256: str | None
    error: str | None


class TargetStatusFields(TypedDict):
    ok: bool
    protocol: str
    operation_id: str
    archive_id: str
    request_sha256: str
    registered: bool
    phase: str
    worker_active: bool
    action: str | None
    kernel_status: ApplyStatus | None
    backend_supported: bool
    target_ready: bool
    apply_available: bool
    blockers: list[str]
    retry_available: bool
    retry_in_progress: bool
    terminal_sha256: str | None
    error: str | None


class TargetStatus(TargetStatusFields, total=False):
    preview: Mapping[str, object]
    apply_review_sha256: str | None
    retry: RetryReply
    requires_fresh_preview: bool


class ArchiveInspection(TypedDict):
    archive: ArchiveSummary
    source_manifest_sha256: str
    uncompressed_bytes: int
    entries: int
    generated_bytecode_files: int
    materialized_tree_sha256: str
    identities: dict[str, dict[str, int]]
    vpn_udp_ports: list[int]
    vpn_ports_verified: bool


class StageMarker(TypedDict):
    protocol: str
    id: str
    review_sha256: str
    archive_sha256: str
    source_manifest_sha256: str
    images_sha256: str
    image_manifest_sha256: str
    portable_receipt_sha256: str
    image_bytes: int
    tree_sha256: str
    created_at: str


class ImageContent(TypedDict):
    exported_configs: dict[str, str]
    rootfs_sha256: dict[str, str]


class VerifiedArchive(ArchiveInspection):
    ok: bool
    protocol: str
    verified: bool


class CompatibilityPlan(VerifiedArchive):
    target_layout: str
    target_manifest_sha256: str | None
    target_running_containers: list[str]
    target_active_units: list[str]
    target_offline_ready: bool
    same_layout: bool
    same_source: bool
    apply_available: bool
    blockers: list[str]


class CleanArchivePlan(VerifiedArchive):
    target_kind: str
    target_empty: bool
    target_conflicts: int
    target_unsafe_paths: int
    target_identity_conflicts: int
    apply_available: bool
    blockers: list[str]


class DockerTarget(TypedDict):
    available: bool
    architecture: str | None
    conflicts: int | None
    root_free_bytes: int | None


class PortableReviewFields(CleanArchivePlan):
    portable_verified: bool
    host_archive_sha256: str
    images_sha256: str
    image_manifest_sha256: str
    portable_receipt_sha256: str
    image_count: int
    image_bytes: int
    image_platforms: dict[str, ImagePlatform]
    target_docker_available: bool
    target_docker_architecture: str | None
    target_docker_conflicts: int | None
    target_ports_in_use: int | None
    target_vpn_ports_in_use: int | None
    target_free_bytes: int
    required_free_bytes: int
    backend_supported: bool
    target_ready: bool


class PortableCleanPlan(PortableReviewFields):
    review_sha256: str


CleanPlanView = PortableCleanPlan


class StageCreated(TypedDict):
    ok: bool
    protocol: str
    id: str
    staged: bool
    entries: int
    uncompressed_bytes: int
    apply_available: bool
    blockers: list[str]


class StageStatus(StageCreated):
    verified: bool
    tree_sha256: str


class PortableStageStatus(TypedDict):
    ok: bool
    protocol: str
    id: str
    staged: bool
    verified: bool
    active_units: list[str]
    receipt_protocol: str
    review_sha256: str
    tree_sha256: str
    host_archive_sha256: str
    images_sha256: str
    image_manifest_sha256: str
    portable_receipt_sha256: str
    image_bytes: int
    backend_supported: bool
    apply_available: bool
    blockers: list[str]


class PortableMetadataHashes(TypedDict):
    image_manifest_sha256: str
    portable_receipt_sha256: str


class BaseApplyReview(TypedDict):
    protocol: str
    id: str
    stage_review_sha256: str
    target_review_sha256: str
    tree_sha256: str
    host_archive_sha256: str
    images_sha256: str
    image_manifest_sha256: str
    portable_receipt_sha256: str
    active_units: list[str]
    blockers: list[str]
