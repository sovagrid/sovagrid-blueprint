# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Public HTTPS settings and validated helper responses."""

from __future__ import annotations

from typing import TypedDict


class _PublicWebAddress(TypedDict):
    mode: str
    address: str
    acme_environment: str


class PublicWebConfig(_PublicWebAddress, total=False):
    panel_path: str
    root_behavior: str


class PublicWebRequest(TypedDict, total=False):
    config: PublicWebConfig
    expected_state_sha256: str | None
    source_manifest_sha256: str


class PublicWebReply(TypedDict, total=False):
    protocol: int
    ok: bool
    expected_state_sha256: str | None
    enabled: bool
    config: PublicWebConfig | None
    changed: bool
    source_manifest_sha256: str
    url: str
    certificate_verified: bool
