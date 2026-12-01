# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Types for native functions whose ABI is declared at the call site."""

from __future__ import annotations

from typing import Protocol
from collections.abc import Sequence


class NativeFunction(Protocol):
    argtypes: Sequence[object]
    restype: object

    def __call__(self, *arguments: object) -> int: ...


class NativeLibrary(Protocol):
    def __getattr__(self, name: str) -> NativeFunction: ...
