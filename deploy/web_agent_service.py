#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Root side of the Web remote-Agent enrollment socket.

Only the fixed SSH and Connect enrollment operations are accepted. The Web
gateway must first check same-origin and unrestricted admin access; this
service independently checks the same live Hub session on every request.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from typing import TYPE_CHECKING, BinaryIO, cast

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import threading


_DEPLOY = Path(__file__).resolve().parent
_BEARER = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_ACTIONS = frozenset({"prepare", "apply", "resume", "cleanup", "interrupt", "status", "list", "capabilities",
                      "managed-monitoring-preview", "managed-monitoring-apply",
                      "agent-features-preview", "agent-features-apply",
                      "vpn-source-preview", "vpn-source-apply", "vpn-source-recover",
                      "wg-control-preview", "wg-control-apply", "wg-control-recover",
                      "amnezia-provision-preview", "amnezia-provision-apply",
                      "amnezia-provision-recover",
                      "restore-import-init", "restore-import-status", "restore-import-chunk", "restore-import-delete",
                      "restore-prepare", "restore-status", "restore-list", "restore-inspect", "restore-preview",
                      "restore-start", "restore-recover", "restore-retry"})
_MAX_REQUEST = 160 * 1024  # Legacy non-chain framing, including the newline.
_MAX_CHAIN_REQUEST = 1280 * 1024  # Includes the gateway envelope and newline.
_MAX_CHAIN_BODY = 1200 * 1024  # Public HTTP bytes, excluding the broker envelope.
_MAX_REPLY = 32 * 1024 - 1  # Gateway's 32 KiB limit includes the newline.
_GATEWAY_UID = 10003
_PUBLIC_WEB_LOCK = Path("/var/lib/sovagrid/.public-web.lock")


def _trusted_imports() -> None:
    """The isolated interpreter imports only the installed, root-owned tree."""
    if os.geteuid() == 0:
        if _DEPLOY != Path("/opt/sovagrid-src/sovagrid-blueprint/deploy"):
            raise RuntimeError("Web Agent service requires the managed source")
        for directory in (Path("/opt"), Path("/opt/sovagrid-src"),
                          _DEPLOY.parent, _DEPLOY):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("Web Agent service source is not root-owned")
    sys.dont_write_bytecode = True
    if str(_DEPLOY) not in sys.path:
        sys.path.insert(0, str(_DEPLOY))


_trusted_imports()
if TYPE_CHECKING:
    from deploy.web_agent_types import (CredentialLike, FeatureSelection, JobArguments, JumpConnectionArguments,
                                       Login, RestoreRoute, ServicePayload, SourceArguments, TargetArguments)
    from sovagrid_connect.agent_rpc import AgentRPC
    from sovagrid_connect.enrollment_journal import EnrollmentJournal
    from deploy.web_agent_target_ssh import PinnedChainSSH
    from deploy.web_agent_local_rpc import LocalHubFacade, LocalHubRPC
else:
    from web_agent_local_rpc import LocalHubFacade, LocalHubRPC  # noqa: E402
if TYPE_CHECKING:
    from deploy import web_agent_target_ssh
else:
    import web_agent_target_ssh  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_agent_target_ssh import PinnedTargetSSH, TargetSSHError, host_key_alias, reviewed_key_blob
else:
    from web_agent_target_ssh import PinnedTargetSSH, TargetSSHError, host_key_alias, reviewed_key_blob  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_vpn_types import SourceExpected, WireguardExpected
    from deploy.web_agent_jobs import ControllerBinding, JobError, MAX_CHAIN_HOPS, MIN_CHAIN_HOPS, WebAgentJobs
else:
    from web_agent_jobs import ControllerBinding, JobError, MAX_CHAIN_HOPS, MIN_CHAIN_HOPS, WebAgentJobs  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_vpn_source import VpnSourceError, VpnSourceJobs
else:
    from web_vpn_source import VpnSourceError, VpnSourceJobs  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_wireguard_control import WireguardControlError, WireguardControlJobs
else:
    from web_wireguard_control import WireguardControlError, WireguardControlJobs  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_amnezia_provision import AmneziaProvisionError, AmneziaProvisionJobs
else:
    from web_amnezia_provision import AmneziaProvisionError, AmneziaProvisionJobs  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_restore import WebRestoreJobs, RestoreError
else:
    from web_restore import WebRestoreJobs, RestoreError  # noqa: E402
if TYPE_CHECKING:
    from deploy.web_agent_features import AgentFeatureJobs, AgentFeatureError
else:
    from web_agent_features import AgentFeatureJobs, AgentFeatureError  # noqa: E402
if TYPE_CHECKING:
    from deploy import managed_monitoring
else:
    import managed_monitoring  # noqa: E402
from sovagrid_connect.agent_enrollment import AgentEnrollment  # noqa: E402
from sovagrid_connect.core import ConnectionOptions  # noqa: E402
from sovagrid_connect.enrollment_api import EnrollmentAPI, EnrollmentAPIError  # noqa: E402


class RequestError(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class Credential:
    """Short-lived request fields; the SSH broker owns its separate live copy."""

    def __init__(self, payload: Mapping[str, object]) -> None:
        method = payload.get("method")
        password = payload.get("password")
        private_key = payload.get("private_key")
        passphrase = payload.get("passphrase")
        if (method not in ("password", "private_key") or
                not isinstance(password, str) or not isinstance(private_key, str) or not isinstance(passphrase, str) or
                len(password.encode("utf-8")) > 1024 or len(passphrase.encode("utf-8")) > 1024 or
                len(private_key.encode("utf-8")) > 65536 or
                (method == "password" and (not password or private_key or passphrase)) or
                (method == "private_key" and (not private_key or password))):
            raise RequestError("INVALID_INPUT")
        self.method = method
        self.password = password
        self.private_key = private_key
        self.passphrase = passphrase

    def wipe(self) -> None:
        self.password = self.private_key = self.passphrase = ""


class RouteCredential(Credential):
    """An installer route owns a short-lived, independent credential per endpoint."""

    def __init__(self, payload: ServicePayload) -> None:
        super().__init__(payload)
        self.target_host_key_blob = ""
        self.jump: Login | None = None
        self.hops: tuple[Login, ...] = ()
        if "jump" in payload:
            target_blob = payload.get("host_key_blob")
            jump = payload["jump"]
            if (not isinstance(target_blob, str) or len(target_blob) > 12000 or
                    not isinstance(jump.get("host_key_blob"), str) or
                    len(jump["host_key_blob"]) > 12000):
                raise RequestError("INVALID_INPUT")
            second = Credential(cast("ServicePayload", jump))
            self.target_host_key_blob = target_blob
            self.jump = {"host": jump["host"], "port": jump["port"],
                         "username": jump["username"], "fingerprint": jump["fingerprint"],
                         "host_key_blob": jump["host_key_blob"], "method": second.method,
                         "password": second.password, "private_key": second.private_key,
                         "passphrase": second.passphrase}
        elif "hops" in payload:
            self._set_chain(payload)

    def _set_chain(self, payload: ServicePayload) -> None:
        try:
            for node in (payload, *payload["hops"]):
                if (not isinstance(node["host"], str) or not isinstance(node["username"], str) or
                        type(node["port"]) is not int):
                    raise RequestError("INVALID_INPUT")
                Credential(cast("ServicePayload", node))
                reviewed_key_blob(node["host_key_blob"], node["fingerprint"])
        except TargetSSHError:
            raise RequestError("INVALID_INPUT") from None
        self.target_host_key_blob = payload["host_key_blob"]
        self.hops = tuple(cast("Login", dict(hop)) for hop in payload["hops"])

    def wipe(self) -> None:
        super().wipe()
        self.target_host_key_blob = ""
        if self.jump is not None:
            for key in ("password", "private_key", "passphrase"):
                cast("dict[str, object]", self.jump)[key] = ""
        for hop in self.hops:
            _wipe_login(hop)


def _chain_transport() -> type[PinnedChainSSH]:
    transport = getattr(web_agent_target_ssh, "PinnedChainSSH", None)
    if not callable(transport):
        raise JobError("RUNTIME_UNAVAILABLE")
    return cast("type[PinnedChainSSH]", transport)


def _target_factory(*, target_options: ConnectionOptions, fingerprint: str,
                    credential: CredentialLike, journal: EnrollmentJournal,
                    progress: Callable[[str], None]) -> ControllerBinding:
    target: TargetArguments = dict(host=target_options.host, port=target_options.port,
        username=target_options.user, fingerprint=fingerprint, method=credential.method,
        password=credential.password, private_key=credential.private_key,
        passphrase=credential.passphrase,
        target_host_key_blob=cast(str, getattr(credential, "target_host_key_blob", "")))
    hops = cast("tuple[Login, ...]", getattr(credential, "hops", ()))
    transport: PinnedTargetSSH | PinnedChainSSH
    if hops:
        transport = _chain_transport()(logical_options=target_options, hops=hops, **target)
    else:
        transport = PinnedTargetSSH(jump=cast("Login | None", getattr(credential, "jump", None)), **target)
    transport.__enter__()
    try:
        tunnel = LocalHubFacade()

        def rpc_factory(options: ConnectionOptions, *, role: str,
                        progress: Callable[[str], None] | None = None) -> AgentRPC:
            if role == "hub":
                return LocalHubRPC(options, role=role, progress=progress)
            if role == "target":
                return transport.target_rpc(options, progress=progress)
            raise ValueError("unsupported enrollment role")

        controller = AgentEnrollment(tunnel, journal=journal,
                                     rpc_factory=rpc_factory, progress=progress)
        return ControllerBinding(controller, transport.options, transport.close)
    except BaseException:
        transport.close()
        raise


def _authorize(token: object) -> None:
    if not isinstance(token, str) or _BEARER.fullmatch(token) is None:
        raise RequestError("AUTH_REQUIRED")
    api = EnrollmentAPI(LocalHubFacade())
    try:
        api.adopt_bearer(token)
        api.verify()
    except EnrollmentAPIError as error:
        raise RequestError("ADMIN_FORBIDDEN" if error.status == 403 else
                           "AUTH_REQUIRED" if error.status == 401 else "HUB_UNAVAILABLE") from None
    except Exception:
        raise RequestError("HUB_UNAVAILABLE") from None
    finally:
        api.logout()  # Borrowed browser sessions are never revoked here.


def _fields(payload: object, required: frozenset[str]) -> ServicePayload:
    if type(payload) is not dict or set(payload) != required:
        raise RequestError("INVALID_INPUT")
    return cast("ServicePayload", payload)


_LOGIN = frozenset({"host", "port", "username", "method", "fingerprint",
                    "password", "private_key", "passphrase"})
_JUMP_LOGIN = _LOGIN | {"host_key_blob"}
_PREPARE = _LOGIN | {"name", "hub_host", "hub_port", "local_port"}
_RESUME = _LOGIN | {"request_id"}


def _options(payload: ServicePayload) -> ConnectionOptions:
    try:
        jump = payload.get("jump")
        extra: JumpConnectionArguments = ({} if jump is None else {
            "jump_host": jump["host"], "jump_user": jump["username"],
            "jump_port": jump["port"],
            "jump_host_key_alias": host_key_alias(jump["fingerprint"]),
        })
        return ConnectionOptions(host=payload["host"], user=payload["username"],
                                 port=payload["port"], **extra).validated()
    except (ValueError, TypeError, OSError, TargetSSHError):
        raise RequestError("INVALID_INPUT") from None


def _vpn_route_credential(payload: object, fields: frozenset[str]) -> RouteCredential:
    jumped = type(payload) is dict and "jump" in payload
    payload = _fields(payload, fields | {"host_key_blob", "jump"} if jumped else fields)
    if jumped:
        _fields(payload["jump"], _JUMP_LOGIN)
    return RouteCredential(payload)


def _enrollment_credential(payload: object, fields: frozenset[str]) -> RouteCredential:
    if type(payload) is dict and "hops" in payload:
        _fields(payload, fields | {"host_key_blob", "hops"})
        hops = payload["hops"]
        if type(hops) is not list or not MIN_CHAIN_HOPS <= len(hops) <= MAX_CHAIN_HOPS:
            raise RequestError("INVALID_INPUT")
        for hop in hops:
            _fields(hop, _JUMP_LOGIN)
        return RouteCredential(cast("ServicePayload", payload))
    return _vpn_route_credential(payload, fields)


def _wipe_login(payload: object) -> None:
    if type(payload) is dict:
        for key in ("password", "private_key", "passphrase"):
            if key in payload:
                payload[key] = ""


def _wipe_route_payload(payload: object) -> None:
    if type(payload) is not dict:
        return
    _wipe_login(payload)
    _wipe_login(payload.get("jump"))
    if type(payload.get("hops")) is list:
        for hop in payload["hops"]:
            _wipe_login(hop)


@contextmanager
def _stable_public_web(*, expected_uid: int = 0, expected_gid: int = 0) -> Iterator[None]:
    """Keep direct run.sh from replacing the installed tree during a job.

    Both updaters take the enrollment lock before this public lock. Jobs take
    this shared lock first, then nonblocking enrollment admission, so neither
    a direct installer nor an updater can change the source mid-operation.
    """
    descriptor = None
    try:
        descriptor = os.open(_PUBLIC_WEB_LOCK, os.O_RDWR | os.O_NOFOLLOW)
        info = os.fstat(descriptor)
        path_info = _PUBLIC_WEB_LOCK.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or
                info.st_gid != expected_gid or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or
                (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino)):
            raise RequestError("BUSY")
        fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except (OSError, RequestError):
        if descriptor is not None:
            os.close(descriptor)
        raise RequestError("BUSY") from None
    try:
        yield
    finally:
        os.close(descriptor)


def dispatch(jobs: WebAgentJobs, request: object, *, authorize: Callable[[str], None] = _authorize,
             agent_features: AgentFeatureJobs | None = None,
             vpn_source: VpnSourceJobs | None = None,
             wg_control: WireguardControlJobs | None = None,
             amnezia_provision: AmneziaProvisionJobs | None = None,
             restore: WebRestoreJobs | None = None, binary: bytes | None = None) -> object:
    if type(request) is not dict or set(request) != {"action", "session_token", "payload"}:
        raise RequestError("INVALID_INPUT")
    action, token, payload = request["action"], cast(str, request["session_token"]), request["payload"]
    if not isinstance(action, str) or action not in _ACTIONS:
        raise RequestError("INVALID_INPUT")
    try:
        authorize(token)
        if action in ("managed-monitoring-preview", "managed-monitoring-apply"):
            operation = action.removeprefix("managed-monitoring-")
            with managed_monitoring.operation_lock(), _stable_public_web():
                authorize(token)
                return managed_monitoring.execute(operation, payload, authorize=lambda: authorize(token))
        with _stable_public_web():
            return _dispatch_authorized(jobs, action, token, payload,
                                        agent_features=agent_features,
                                        vpn_source=vpn_source, wg_control=wg_control,
                                        amnezia_provision=amnezia_provision,
                                        restore=restore, binary=binary,
                                        recheck_admin=lambda: authorize(token))
    finally:
        if action in ("prepare", "resume"):
            _wipe_route_payload(payload)


def _dispatch_authorized(jobs: WebAgentJobs, action: str, token: str, payload: object,
                         *, agent_features: AgentFeatureJobs | None = None,
                         vpn_source: VpnSourceJobs | None = None,
                         wg_control: WireguardControlJobs | None = None,
                         amnezia_provision: AmneziaProvisionJobs | None = None,
                         restore: WebRestoreJobs | None = None, binary: bytes | None = None,
                         recheck_admin: Callable[[], None] = lambda: None) -> object:
    payload = cast("ServicePayload", payload)
    if action == "capabilities":
        _fields(payload, frozenset())
        _chain_transport()
        return {"protocol": 1, "max_hops": MAX_CHAIN_HOPS, "max_body_bytes": _MAX_CHAIN_BODY}
    if action.startswith("agent-features-"):
        try:
            if agent_features is None:
                raise RequestError("RUNTIME_UNAVAILABLE")
            operation = action.removeprefix("agent-features-")
            terminal_only = type(payload) is dict and "permission" in payload
            selection = {"permission", "terminal_enabled"} if terminal_only else {"features"}
            extra = {"server_id"} | selection | ({"expected_review_sha256", "confirm"}
                if operation == "apply" else set())
            credential = _vpn_route_credential(payload, _LOGIN | extra)
            try:
                if terminal_only and (payload["permission"] != "terminal" or
                        not (type(payload["terminal_enabled"]) is bool or
                             payload["terminal_enabled"] is None and operation == "preview")):
                    raise RequestError("INVALID_INPUT")
                return agent_features.execute(operation, server_id=payload["server_id"],
                    **cast("FeatureSelection", {key: cast("Mapping[str, object]", payload)[key] for key in selection}), options=_options(payload),
                    fingerprint=payload["fingerprint"], credential=credential,
                    session_token=token, expected_review_sha256=payload.get("expected_review_sha256"),
                    confirm=payload.get("confirm"), authorize=recheck_admin)
            finally:
                credential.wipe()
        finally:
            _wipe_route_payload(payload)
    if action.startswith("restore-"):
        if restore is None:
            raise RequestError("RUNTIME_UNAVAILABLE")
        operation = action.removeprefix("restore-")
        if operation == "import-init":
            _fields(payload, frozenset({"source_id", "archive_id", "artifacts"}))
            return restore.imports.init(payload)
        if operation in ("import-status", "status"):
            key = "source_id" if operation == "import-status" else "operation_id"
            _fields(payload, frozenset({key}))
            return restore.imports.status(cast("Mapping[str, object]", payload)[key]) if operation == "import-status" else restore.status(cast("Mapping[str, object]", payload)[key])
        if operation == "import-chunk":
            _fields(payload, frozenset({"source_id", "part", "offset", "length", "sha256"}))
            return restore.imports.receive(payload, binary)
        if operation == "import-delete":
            _fields(payload, frozenset({"source_id", "confirm"}))
            if payload["confirm"] is not True:
                raise RequestError("INVALID_INPUT")
            return restore.delete_import(payload["source_id"])
        if operation == "list":
            _fields(payload, frozenset())
            return restore.list()
        extras = {"operation_id"}
        if operation == "prepare":
            extras.add("source")
        elif operation in ("start", "recover", "retry"):
            extras |= {"expected_revision", "confirm"}
            if operation == "start":
                extras.add("apply_review_sha256")
            if operation == "retry":
                extras.add("terminal_sha256")
        try:
            credential = _vpn_route_credential(payload, _LOGIN | extras)
            try:
                if operation in ("start", "recover", "retry") and payload["confirm"] is not True:
                    raise RequestError("INVALID_INPUT")
                args: RestoreRoute = {"options": _options(payload), "fingerprint": payload["fingerprint"],
                        "credential": credential, "authorize": recheck_admin}
                if operation == "prepare":
                    return restore.prepare(payload["operation_id"], payload["source"], **args)
                return restore.control(payload["operation_id"], operation, **args,
                    expected_revision=payload.get("expected_revision"),
                    apply_review_sha256=payload.get("apply_review_sha256"),
                    terminal_sha256=payload.get("terminal_sha256"))
            finally:
                credential.wipe()
        finally:
            _wipe_route_payload(payload)
    if action.startswith("amnezia-provision-"):
        try:
            if amnezia_provision is None:
                raise RequestError("RUNTIME_UNAVAILABLE")
            operation = action.removeprefix("amnezia-provision-")
            extra = {"listen_port", "subnet", "route_mode"}
            if operation == "apply":
                extra |= {"expected_state", "confirm"}
            elif operation == "recover":
                extra = {"confirm"}
            credential = _vpn_route_credential(payload, _LOGIN | extra)
            try:
                options = _options(payload)
                return amnezia_provision.execute(operation, options=options,
                    fingerprint=payload["fingerprint"], credential=credential,
                    listen_port=payload.get("listen_port"), subnet=payload.get("subnet"),
                    route_mode=payload.get("route_mode"),
                    expected_state=payload.get("expected_state"), confirm=payload.get("confirm"))
            finally:
                credential.wipe()
        finally:
            _wipe_route_payload(payload)
    if action.startswith("wg-control-"):
        try:
            if wg_control is None:
                raise RequestError("RUNTIME_UNAVAILABLE")
            operation = action.removeprefix("wg-control-")
            extra = {"expected", "confirm"} if operation == "apply" else \
                    {"confirm"} if operation == "recover" else set()
            credential = _vpn_route_credential(payload, _LOGIN | extra)
            try:
                options = _options(payload)
                return wg_control.execute(operation, options=options,
                    fingerprint=payload["fingerprint"], credential=credential,
                    expected=cast("WireguardExpected | None", payload.get("expected")),
                    confirm=cast("bool | None", payload.get("confirm")))
            finally:
                credential.wipe()
        finally:
            _wipe_route_payload(payload)
    if action.startswith("vpn-source-"):
        try:
            if vpn_source is None:
                raise RequestError("RUNTIME_UNAVAILABLE")
            optional_maintenance = action == "vpn-source-apply" and "maintenance" in payload
            if optional_maintenance and payload["maintenance"] is not True:
                raise RequestError("INVALID_REQUEST")
            credential = _vpn_route_credential(payload, _LOGIN | (
                {"expected"} | ({"maintenance"} if optional_maintenance else set())
                if action == "vpn-source-apply" else set()))
            try:
                options = _options(payload)
                source_args: SourceArguments = {}
                if optional_maintenance:
                    source_args["maintenance"] = True
                if action in ("vpn-source-apply", "vpn-source-recover"):
                    source_args["recheck_admin"] = recheck_admin
                return vpn_source.execute(action.removeprefix("vpn-source-"), options=options,
                    fingerprint=payload["fingerprint"], credential=credential,
                    expected=cast("SourceExpected | None", payload.get("expected")), **source_args)
            finally:
                credential.wipe()
        finally:
            _wipe_route_payload(payload)
    if action in ("prepare", "resume"):
        fields = _PREPARE if action == "prepare" else _RESUME
        credential = _enrollment_credential(payload, fields)
        try:
            job_args: JobArguments = {"target_options": _options(payload),
                    "reviewed_fingerprint": payload["fingerprint"],
                    "credential": credential, "session_token": token}
            if action == "prepare":
                return jobs.prepare(**job_args, name=payload["name"],
                    hub_host=payload["hub_host"], hub_port=payload["hub_port"],
                    local_port=payload["local_port"])
            return jobs.resume(payload["request_id"], **job_args)
        finally:
            credential.wipe()
    if action in ("apply", "cleanup"):
        _fields(payload, frozenset({"request_id", "expected_revision"}))
        operation_handler = jobs.apply if action == "apply" else jobs.cleanup
        return operation_handler(payload["request_id"], payload["expected_revision"])
    if action == "status":
        _fields(payload, frozenset({"request_id"}))
        return jobs.status(payload["request_id"])
    if action == "interrupt":
        if type(payload) is not dict or set(payload) not in (set(), {"request_id"}):
            raise RequestError("INVALID_INPUT")
        return jobs.interrupt(payload.get("request_id"))
    _fields(payload, frozenset())
    return jobs.list()


def _reply(value: Mapping[str, object]) -> bytes:
    try:
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raw = b'{"ok":false,"error":"OPERATION_FAILED"}'
    if len(raw) > _MAX_REPLY:
        raw = b'{"ok":false,"error":"RESPONSE_TOO_LARGE"}'
    return raw + b"\n"


def _handle(connection: socket.socket, jobs: WebAgentJobs,
            *, peer_uid: int | None = None, authorize: Callable[[str], None] = _authorize,
            agent_features: AgentFeatureJobs | None = None,
            vpn_source: VpnSourceJobs | None = None,
            wg_control: WireguardControlJobs | None = None,
            amnezia_provision: AmneziaProvisionJobs | None = None,
            restore: WebRestoreJobs | None = None) -> None:
    with connection:
        connection.settimeout(30)
        raw = bytearray()
        request: object = None
        incoming: BinaryIO | None = None
        response: dict[str, object]
        try:
            if peer_uid is None:
                if not hasattr(socket, "SO_PEERCRED"):
                    raise RequestError("FORBIDDEN")
                pid, uid, _gid = struct.unpack("3i", connection.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if pid <= 0 or uid != _GATEWAY_UID:
                    raise RequestError("FORBIDDEN")
            elif peer_uid != _GATEWAY_UID:
                raise RequestError("FORBIDDEN")
            incoming = connection.makefile("rb")
            raw.extend(incoming.readline(_MAX_CHAIN_REQUEST + 1))
            if not raw.endswith(b"\n") or len(raw) > _MAX_CHAIN_REQUEST:
                raise RequestError("INVALID_INPUT")

            def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
                value: dict[str, object] = {}
                for key, item in pairs:
                    if key in value:
                        raise ValueError("duplicate key")
                    value[key] = item
                return value

            request = cast(object, json.loads(raw, object_pairs_hook=unique))
            if len(raw) > _MAX_REQUEST:
                payload = request.get("payload") if type(request) is dict else None
                if (type(payload) is not dict or cast("Mapping[str, object]", request).get("action") not in ("prepare", "resume") or
                        type(payload.get("hops")) is not list):
                    raise RequestError("INVALID_INPUT")
            binary = None
            if type(request) is dict and request.get("action") == "restore-import-chunk":
                authorize(cast(str, request.get("session_token")))
                length = request.get("payload", {}).get("length")
                if type(length) is not int or not 0 < length <= 4 * 1024**2:
                    raise RequestError("INVALID_INPUT")
                connection.settimeout(300)
                binary = incoming.read(length)
                if len(binary) != length:
                    raise RequestError("INVALID_INPUT")
            result = dispatch(jobs, request, authorize=authorize,
                              agent_features=agent_features,
                              vpn_source=vpn_source, wg_control=wg_control,
                              amnezia_provision=amnezia_provision, restore=restore, binary=binary)
            response = {"ok": True, "result": result}
        except (JobError, RequestError, VpnSourceError, WireguardControlError, AgentFeatureError,
                AmneziaProvisionError, RestoreError, managed_monitoring.MonitoringError) as error:
            response = {"ok": False, "error": error.code}
            if getattr(error, "request_id", None) is not None:
                response["request_id"] = getattr(error, "request_id")
        except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            response = {"ok": False, "error": "INVALID_INPUT"}
        except Exception:
            response = {"ok": False, "error": "OPERATION_FAILED"}
        finally:
            if type(request) is dict:
                _wipe_route_payload(request.get("payload"))
            if incoming is not None:
                incoming.close()
            raw[:] = b"\0" * len(raw)
        try:
            connection.settimeout(5)
            connection.sendall(_reply(response))
        except OSError:
            pass


def _systemd_socket() -> socket.socket:
    if os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid()) or \
            os.environ.get("LISTEN_FDS") != "1":
        raise RuntimeError("Web Agent service requires one systemd socket")
    listener = socket.socket(fileno=3)
    if listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM:
        raise RuntimeError("Unexpected Web Agent socket")
    if listener.getsockname() != "/run/sovagrid-web-agent/control.sock":
        raise RuntimeError("Unexpected Web Agent socket path")
    return listener


def serve(listener: socket.socket, jobs: WebAgentJobs,
          vpn_source: VpnSourceJobs | None = None,
          wg_control: WireguardControlJobs | None = None,
          amnezia_provision: AmneziaProvisionJobs | None = None,
          restore: WebRestoreJobs | None = None,
          agent_features: AgentFeatureJobs | None = None) -> None:
    slots = threading.BoundedSemaphore(8)
    try:
        while True:
            connection, _ = listener.accept()
            if not slots.acquire(blocking=False):
                with connection:
                    try:
                        connection.sendall(_reply({"ok": False, "error": "BUSY"}))
                    except OSError:
                        pass
                continue

            def work(sock: socket.socket) -> None:
                try:
                    _handle(sock, jobs, vpn_source=vpn_source, wg_control=wg_control,
                            agent_features=agent_features,
                            amnezia_provision=amnezia_provision, restore=restore)
                finally:
                    slots.release()

            threading.Thread(target=work, args=(connection,), daemon=True,
                             name="sovagrid-web-agent-request").start()
    finally:
        jobs.close()


def main() -> int:
    if os.geteuid() != 0:
        raise RuntimeError("Web Agent service requires root")
    if TYPE_CHECKING:
        from deploy.web_agent_bundle import ensure_managed_bundle
    else:
        from web_agent_bundle import ensure_managed_bundle
    bundle, digest = ensure_managed_bundle()
    jobs = WebAgentJobs(journal_root=Path("/var/lib/sovagrid/web-agent/jobs"),
                        bundle_path=bundle, bundle_sha256=digest,
                        controller_factory=_target_factory)
    serve(_systemd_socket(), jobs, VpnSourceJobs(jobs), WireguardControlJobs(jobs),
          AmneziaProvisionJobs(jobs), WebRestoreJobs(bundle, digest, source_guard=_stable_public_web),
          AgentFeatureJobs(jobs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
