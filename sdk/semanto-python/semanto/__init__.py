"""Semanto by Trooth: installs trooth, the Python reader of Semanto signed copies (CA-D-002, cli77)."""
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Trooth, LLC
try:
    from importlib.metadata import version as _dist_version

    __version__ = _dist_version("semanto")
except Exception:  # pragma: no cover - only when the package is not installed
    __version__ = "0.2.0"
