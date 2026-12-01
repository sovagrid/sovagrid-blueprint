# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Structural contracts for isolated restore modules.

Only type checkers import this facade; trusted sibling loaders remain unchanged.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Mapping
    from contextlib import AbstractContextManager
    from types import ModuleType
    from pathlib import Path
    from typing import TypeGuard
    import os
    import re
    import tarfile
    from deploy import host_backup as backup
    from deploy.host_backup import Source
    from deploy.host_image_export import (
        ArtifactDigest,
        ImageManifest,
        ImagePlatform,
        ImageReply,
        PortableReceipt,
    )
    from deploy.portable_restore_apply import (
        Fence,
        Identities,
        Images,
        Inputs,
        ImageMetadata,
        RecoveryImageInputs,
        Journal,
        Publisher,
        Services,
    )
    from deploy.portable_restore_runtime import Runtime
    from deploy.portable_restore_shadow import Shadows
    from deploy.portable_restore_queue import Queue
    from deploy.portable_restore_compose import Compose
    from deploy.public_web import PublicWeb, PublicWebError
    from deploy.portable_restore_types import (
        ImageContent,
        PortableMetadataHashes,
        ApplyStatus,
        ApplyPreview,
        ResourcePlan,
        ResourceEntry,
        TreeProof,
        ArchiveInspection,
        StageMarker,
        CleanPlanView,
        RetryStatus,
        RetryReply,
        TransferRequest,
        ReceiverStatus,
        TargetStatus,
    )


class CoreAPI(Protocol):
    @property
    def APPLY_ENABLED(self) -> bool: ...

    @property
    def BINDINGS(self) -> frozenset[str]: ...

    @property
    def Fence(self) -> type[Fence]: ...

    @property
    def ID(self) -> re.Pattern[str]: ...

    @property
    def Identities(self) -> type[Identities]: ...

    @property
    def Images(self) -> type[Images]: ...

    @property
    def ImageMetadata(self) -> type[ImageMetadata]: ...

    @property
    def RecoveryImageInputs(self) -> type[RecoveryImageInputs]: ...

    @property
    def Journal(self) -> type[Journal]: ...

    @property
    def MAX_STEPS(self) -> int: ...

    @property
    def Publisher(self) -> type[Publisher]: ...

    @property
    def Refused(self) -> type[RuntimeError]: ...

    @property
    def SHA(self) -> re.Pattern[str]: ...

    @property
    def Services(self) -> type[Services]: ...

    def _canonical(self, value: object) -> bytes: ...

    def _fingerprint(self, info: os.stat_result) -> tuple[int, ...]: ...

    def _id(self, identity: str) -> str: ...

    def _private(
        self, info: os.stat_result, *, directory: bool, uid: int, gid: int
    ) -> None: ...

    def _read_atomic_private_at(
        self,
        directory_fd: int,
        name: str,
        *,
        maximum: int,
        uid: int,
        gid: int,
        changed_code: str = "RESTORE_INPUT_CHANGED",
        limit_code: str = "RESTORE_INPUT_LIMIT",
    ) -> tuple[bytes, tuple[int, ...]]: ...

    def _read_private_fd(
        self, descriptor: int, *, maximum: int, uid: int, gid: int
    ) -> tuple[bytes, tuple[int, ...]]: ...

    def _rename_noreplace(self, parent_fd: int, source: str, target: str) -> None: ...

    def _resource_digest(self, entries: dict[str, ResourceEntry]) -> str: ...

    def _resource_root(self, path: str) -> str: ...

    def _safe_parent(self, root: Path, target: str, *, uid: int) -> tuple[int, str]: ...

    def _unique(self, pairs: list[tuple[str, object]]) -> dict[str, object]: ...

    def _write(self, fd: int, raw: bytes) -> None: ...

    def apply_host(
        self, restore: RestoreAPI, identity: str, expected_apply_review_sha256: str
    ) -> ApplyStatus: ...

    def host_retry_status(
        self, restore: RestoreAPI, identity: str
    ) -> RetryStatus | None: ...

    def host_status(self, restore: RestoreAPI, identity: str) -> ApplyStatus: ...

    def preview_host(self, restore: RestoreAPI, identity: str) -> ApplyPreview: ...

    def recover_host(self, restore: RestoreAPI, identity: str) -> ApplyStatus: ...

    def retry_host(
        self, restore: RestoreAPI, identity: str, expected_terminal_sha256: str
    ) -> RetryReply: ...

    def transaction_locks(
        self, restore: RestoreAPI, *, images: bool = False
    ) -> AbstractContextManager[tuple[int, ExporterAPI | None]]: ...

    def tree_proof(self, parent_fd: int, name: str) -> TreeProof: ...


class RestoreAPI(Protocol):
    @property
    def Refused(self) -> type[RuntimeError]: ...

    @property
    def PORTABLE_RECEIPT_V2(self) -> str: ...

    @property
    def STAGING(self) -> Path: ...

    def _archive_fd(self, identity: str) -> tuple[int, backup.ArchiveManifest]: ...

    def _hash_archive(
        self, fd: int, manifest: backup.ArchiveManifest, *, deadline: float
    ) -> tuple[int, ...]: ...

    def _inspect_tar(
        self,
        fd: int,
        manifest: backup.ArchiveManifest,
        sources: tuple[backup.Source, ...],
        *,
        deadline: float,
        managed_unit_hashes: dict[str, str] | None = None,
    ) -> ArchiveInspection: ...

    def _member_path(self, member: tarfile.TarInfo) -> tuple[str, bool]: ...

    def _portable_apply_preview_base(
        self, identity: str, *, _root_fd: int | None = None
    ) -> ApplyPreview: ...

    def _portable_export_module(self) -> ExporterAPI: ...

    def _portable_metadata_hashes(
        self, exporter: ExporterAPI, identity: str
    ) -> PortableMetadataHashes: ...

    def _read_portable_marker(self, root_fd: int, identity: str) -> StageMarker: ...

    def _require_root(self) -> None: ...

    def _sibling(self, filename: str, name: str) -> ModuleType: ...

    def _stage_tree_digest(self, path: Path, *, deadline: float) -> str: ...

    def _staging_root(self) -> tuple[Path, int]: ...

    @property
    def backup(self) -> BackupAPI: ...

    def portable_apply_preview(
        self, identity: str, *, _root_fd: int | None = None
    ) -> ApplyPreview: ...

    def portable_clean_plan(self, identity: str) -> CleanPlanView: ...

    def portable_stage(
        self, identity: str, expected_review_sha256: str
    ) -> Mapping[str, object]: ...


class BackupAPI(Protocol):
    @property
    def Refused(self) -> type[RuntimeError]: ...

    @property
    def MAX_FILES(self) -> int: ...

    @property
    def OUTPUT(self) -> Path: ...

    @property
    def PROTOCOL(self) -> str: ...

    @property
    def ROOT(self) -> Path: ...

    @property
    def ROOT_GID(self) -> int: ...

    @property
    def ROOT_UID(self) -> int: ...

    def _host(self, path: str | Path) -> Path: ...

    def _safe_open(self, path: Path, *, directory: bool = False) -> int: ...

    def _sources(self, layout: str) -> tuple[Source, ...]: ...


class ReceiverAPI(Protocol):
    def load_request(self, operation: str) -> TransferRequest: ...

    def request_status(self, operation: str) -> ReceiverStatus: ...

    def verified_runner(self, operation: str) -> Path: ...


class ExporterAPI(Protocol):
    @property
    def backup(self) -> BackupAPI: ...
    @property
    def restore(self) -> RestoreAPI: ...
    def _read_exact(self, fd: int, limit: int) -> bytes: ...

    @property
    def MAX_IMAGE_BYTES(self) -> int: ...

    @property
    def MAX_IMAGE_MANIFEST(self) -> int: ...

    @property
    def MAX_IMAGE_SECONDS(self) -> int: ...

    @property
    def MAX_PORTABLE_RECEIPT(self) -> int: ...

    @property
    def MIN_FREE(self) -> int: ...

    @property
    def PORTABLE_RECEIPT(self) -> str: ...

    @property
    def Refused(self) -> type[RuntimeError]: ...

    def _artifact(self, identity: str) -> tuple[Path, int, int, ImageManifest]: ...

    def _hash_tar(
        self, fd: int, record: ArtifactDigest, *, deadline: float
    ) -> tuple[int, ...]: ...

    def _inspect_image_tar(
        self,
        fd: int,
        image_ids: dict[str, str],
        *,
        deadline: float,
        platforms: dict[str, ImagePlatform] | None = None,
        source_rootfs: dict[str, str] | None = None,
        exported_configs: dict[str, str] | None = None,
        runtime_ids: dict[str, list[str]] | None = None,
    ) -> int: ...

    def _manifest(self, fd: int, identity: str) -> ImageManifest: ...

    def _output(self, *, create: bool) -> tuple[Path, int]: ...

    def _save_images(
        self, refs: list[str], fd: int, destination: Path | int, *, deadline: float
    ) -> tuple[int, str]: ...

    def _valid_portable_receipt(
        self, value: object, identity: str, record: ImageManifest
    ) -> TypeGuard[PortableReceipt]: ...

    def verify(self, identity: str, *, require_receipt: bool = False) -> ImageReply: ...


class SecurityAPI(Protocol):
    @property
    def SQL_PROBE(self) -> str: ...

    def bundle_supports(self, source: Path) -> frozenset[str]: ...

    def parse_features(self, value: object) -> frozenset[str]: ...


class RuntimeAPI(Protocol):
    @property
    def Runtime(self) -> type[Runtime]: ...
    def persist(
        self, restore: RestoreAPI, core: CoreAPI, stage_fd: int, plan: ResourcePlan
    ) -> None: ...
    def load(
        self,
        restore: RestoreAPI,
        core: CoreAPI,
        stage_fd: int,
        identity: str,
        bindings: dict[str, str],
    ) -> ResourcePlan: ...


class RetryAPI(Protocol):
    def inspect(
        self, restore: RestoreAPI, core: CoreAPI, identity: str
    ) -> RetryStatus | None: ...
    def retry(
        self, restore: RestoreAPI, core: CoreAPI, identity: str, expected: str
    ) -> RetryReply: ...


class ComposeAPI(Protocol):
    def override(self, plan: ResourcePlan) -> bytes: ...
    @property
    def Compose(self) -> type[Compose]: ...


class ShadowAPI(Protocol):
    @property
    def PARENTS(self) -> frozenset[str]: ...
    @property
    def Shadows(self) -> type[Shadows]: ...


class QueueAPI(Protocol):
    @property
    def Queue(self) -> type[Queue]: ...


class WorkerAPI(Protocol):
    ROOT: Path

    def compose_args(self, source: Path) -> tuple[list[str], dict[str, str]]: ...


class ImageMetadataAPI(Protocol):
    @property
    def images(self) -> ImageContent: ...
    @property
    def platforms(self) -> dict[str, ImagePlatform]: ...
    @property
    def runtime_ids(self) -> dict[str, list[str]]: ...


class StagedImageInputsAPI(Protocol):
    @property
    def exporter(self) -> ExporterAPI: ...
    @property
    def root_uid(self) -> int: ...
    @property
    def root_gid(self) -> int: ...
    @property
    def stage_fd(self) -> int: ...


class LiveImageInputsAPI(Protocol):
    @property
    def images_fd(self) -> int: ...
    def unchanged(self, *, hash_contents: bool = False) -> None: ...


if TYPE_CHECKING:
    from deploy import (
        host_backup,
        host_restore,
        host_image_export,
        managed_security_state,
        portable_restore_apply,
        portable_restore_receiver,
        portable_restore_runtime,
        portable_restore_compose,
        portable_restore_queue,
        portable_restore_shadow,
        portable_restore_retry,
    )

    _backup_api: BackupAPI = host_backup
    _restore_api: RestoreAPI = host_restore
    _exporter_api: ExporterAPI = host_image_export
    _security_api: SecurityAPI = managed_security_state
    _core_api: CoreAPI = portable_restore_apply
    _receiver_api: ReceiverAPI = portable_restore_receiver
    _runtime_api: RuntimeAPI = portable_restore_runtime
    _compose_api: ComposeAPI = portable_restore_compose
    _queue_api: QueueAPI = portable_restore_queue
    _shadow_api: ShadowAPI = portable_restore_shadow
    _retry_api: RetryAPI = portable_restore_retry


class PublicWebAPI(Protocol):
    @property
    def PublicWeb(self) -> type[PublicWeb]: ...
    @property
    def PublicWebError(self) -> type[PublicWebError]: ...


class TargetAPI(Protocol):
    def dispatch_frame(self, identity: str, frame: object) -> TargetStatus: ...


if TYPE_CHECKING:
    from deploy import public_web, portable_restore_target, remote_update_worker

    _public_web_api: PublicWebAPI = public_web
    _target_api: TargetAPI = portable_restore_target
    _worker_api: WorkerAPI = remote_update_worker


if TYPE_CHECKING:
    def _check_image_capabilities(inputs: Inputs) -> None:
        _metadata: ImageMetadataAPI = inputs
        _staged: StagedImageInputsAPI = inputs
        _live: LiveImageInputsAPI = inputs
