#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Enroll the Ubuntu host Agent through the local, certificate-verified Hub API."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import ssl
import stat
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from collections.abc import Mapping
from typing import TypedDict, cast


HUB_URL = "https://localhost:8767"
RECEIPT_NAME = ".agent-enrollment-pending.json"


class EnrollmentResponse(TypedDict, total=False):
    token: str
    id: str
    agent_token: str


def request(path: str, context: ssl.SSLContext, payload: Mapping[str, object] | None = None,
            token: str | None = None, method: str = "POST") -> EnrollmentResponse:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        HUB_URL + path, data=data, headers=headers, method=method
    )
    with urllib.request.urlopen(req, context=context, timeout=10) as response:
        return cast(EnrollmentResponse, json.load(response))


def sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Agent configuration directory must be root-owned and not writable by others")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_private(path: Path, content: str, gid: int, *, mode: int = 0o640) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".agent-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # A link publishes the complete file without replacing even a dangling
        # symlink created since the preflight. A crash may leave the temporary
        # link; matching root-owned files remain safe to read during recovery.
        os.link(temporary, path, follow_symlinks=False)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    sync_directory(path.parent)


def read_private(path: Path, gid: int, mode: int) -> str:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "r", encoding="utf-8", newline="") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or
                (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, gid, mode)):
            raise ValueError("Agent enrollment file ownership, type or permissions changed")
        content = stream.read()
        os.fsync(stream.fileno())
        return content


def config_content(server_id: str, token: Path, ca: Path) -> str:
    config = {
        "hub_url": HUB_URL,
        "server_id": server_id,
        "token_file": str(token),
        "interval_seconds": 30,
        "allow_remote_commands": False,
        "ca_file": str(ca),
    }
    return json.dumps(config, indent=2) + "\n"


def canonical(data: Mapping[str, object]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def receipt_content(parameters: Mapping[str, object], server_id: str,
                    agent_token: str, config: str) -> str:
    data: dict[str, object] = {"version": 1, "parameters": dict(parameters),
                               "server_id": server_id, "agent_token": agent_token,
                               "config": config}
    # Ownership is the local proof; the digest also detects corrupted receipt data.
    data["sha256"] = hashlib.sha256(canonical(data).encode("utf-8")).hexdigest()
    return canonical(data) + "\n"


def finish_enrollment(receipt: Path, parameters: Mapping[str, object],
                      config: Path, token: Path, ca: Path, gid: int) -> str:
    raw: object = json.loads(read_private(receipt, 0, 0o600))
    if not isinstance(raw, dict):
        raise ValueError("Agent enrollment receipt is invalid")
    data = cast(dict[str, object], raw)
    if set(data) != {"version", "parameters", "server_id", "agent_token", "config", "sha256"}:
        raise ValueError("Agent enrollment receipt is invalid")
    digest = data.pop("sha256")
    server_id, agent_token, content = data["server_id"], data["agent_token"], data["config"]
    if (type(data["version"]) is not int or data["version"] != 1 or
            data["parameters"] != dict(parameters) or
            digest != hashlib.sha256(canonical(data).encode("utf-8")).hexdigest() or
            not isinstance(server_id, str) or not server_id or
            not isinstance(agent_token, str) or not agent_token or "\n" in agent_token or
            not isinstance(content, str) or content != config_content(server_id, token, ca)):
        raise ValueError("Agent enrollment receipt or parameters changed")

    files = ((token, agent_token + "\n"), (config, content))
    missing: list[tuple[Path, str]] = []
    # Validate both entries before publishing either missing file. The receipt
    # never supplies a pathname used for a write.
    for path, expected in files:
        try:
            existing = read_private(path, gid, 0o640)
        except FileNotFoundError:
            missing.append((path, expected))
            continue
        if existing != expected:
            raise ValueError("Agent configuration or token differs from the enrollment receipt")
    for path, expected in missing:
        write_private(path, expected, gid)
    sync_directory(config.parent)
    receipt.unlink()
    sync_directory(config.parent)
    return server_id


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--token", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--gid", type=int, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root")
    if args.config.parent != args.token.parent:
        parser.error("Agent configuration and token must share a directory")
    receipt = args.config.parent / RECEIPT_NAME
    if args.config == args.token or receipt in (args.config, args.token):
        parser.error("Agent configuration, token and enrollment receipt must use distinct paths")
    if len(args.name) > 80:
        parser.error("server name is too long")
    sync_directory(args.config.parent)
    parameters = {"name": args.name, "config": str(args.config), "token": str(args.token),
                  "ca": str(args.ca), "gid": args.gid, "hub_url": HUB_URL,
                  "password_file": str(args.password_file) if args.password_file else None}
    if os.path.lexists(receipt):
        server_id = finish_enrollment(receipt, parameters, args.config, args.token, args.ca, args.gid)
        print(f"Agent enrolled as server {server_id}; token saved outside Git.")
        return
    if os.path.lexists(args.config) or os.path.lexists(args.token):
        parser.error("Agent configuration or token already exists; refusing to replace it")

    context = ssl.create_default_context(cafile=str(args.ca))
    if args.password_file:
        password_stat = args.password_file.stat()
        if not stat.S_ISREG(password_stat.st_mode) or args.password_file.is_symlink():
            parser.error("admin password file must be a regular file, not a symlink")
        if password_stat.st_uid != 0 or stat.S_IMODE(password_stat.st_mode) != 0o600:
            parser.error("admin password file must be root-owned, mode 0600")
        username = "admin"
        password = args.password_file.read_text(encoding="utf-8").rstrip("\n")
    else:
        username = input("Hub admin username [admin]: ").strip() or "admin"
        password = getpass.getpass("Hub admin password: ")
    session = request("/api/v1/session", context, {"username": username, "password": password})
    password = ""
    session_token = session["token"]
    try:
        server = request("/api/v1/servers", context, {"name": args.name}, session_token)
        server_id = server["id"]
        agent_token = server["agent_token"]
        content = receipt_content(parameters, server_id, agent_token,
                                  config_content(server_id, args.token, args.ca))
        write_private(receipt, content, 0, mode=0o600)
        finish_enrollment(receipt, parameters, args.config, args.token, args.ca, args.gid)
        print(f"Agent enrolled as server {server_id}; token saved outside Git.")
    finally:
        try:
            request("/api/v1/session", context, token=session_token, method="DELETE")
        except Exception:
            pass  # Session expires naturally; never print its bearer token.


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as exc:
        print(f"Hub API returned HTTP {exc.code}; enrollment stopped.", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Enrollment failed: {exc}", file=sys.stderr)
        sys.exit(1)
